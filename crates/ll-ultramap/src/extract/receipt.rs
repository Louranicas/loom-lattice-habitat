//! Receipt chain heads → `Attests`/`Receipts` edges.
//!
//! Fiber F12 (`DESIGN_ULTRAMAP_P0.md` §12): walks `gates/receipts/<gate>/`
//! chains via [`ll_core`]'s public parsing surface
//! ([`ll_core::parse_chain_json`]/[`ll_core::LatticeReceipt::from_json`]),
//! emitting one [`AnchorKind::ReceiptChainHead`] anchor per gate directory
//! that carries at least one parseable `lattice.receipt.v1`/`fable.receipt.v1`
//! receipt, plus the Exact attestation edges ([`Relation::Receipts`]/
//! [`Relation::Attests`]) that head's own verified, structured evidence ties
//! it to. This is the only Exact attestation source in this crate besides a
//! future code-test surface.
//!
//! # As-built amendment (cross-family SHO closure, P0 hardening pass,
//! # `state/ultramap/sho-p0-lens2-forgery.md`)
//!
//! A live cross-family security review scored this module 28/100 (the
//! worst of four lenses) against the Foundations fiber's sealed
//! [`crate::anchor::Anchor`]/[`crate::repo::ReadCapability`] surface,
//! finding the ORIGINAL design (verbatim-text scanning over every
//! receipt document in a gate directory, plus `STATUS.md`, regardless of
//! verdict) forged three separate ways. This amendment closes all three,
//! plus a fourth (unbounded scan cost) the same review flagged as MEDIUM,
//! and migrates the whole extractor onto the Foundations fiber's
//! [`crate::repo::ReadCapability`] read seam INTERNALLY — every byte this
//! module reads still goes through a capability's fd-relative surface (see
//! below); [`SurfaceExtractor::extract`]'s own public parameter type is
//! `&`[`crate::repo::RepoAt`] (the P0 keystone oracle contract; see
//! `crate::extract`'s own "as-built amendment" doc), and this extractor
//! opens its own capability via [`crate::repo::RepoAt::open_read_capability`]
//! as the first thing its `extract` body does.
//!
//! - **L2#1 (forged attestation).** Trust now comes ONLY from the
//!   resolved, UNIQUE chain head's own `evidence[].value` strings, and
//!   ONLY when that head's `verdict` is [`Verdict::Pass`] — see
//!   [`attestation_corpus`]. `STATUS.md` is no longer read by this module
//!   at all (not merely "not trusted" — there is no code path that opens
//!   it), and every OTHER receipt document in a gate directory (anything
//!   that is not the resolved head) never contributes text to the
//!   attestation corpus, even though it still contributes to head
//!   resolution itself. A `fail`/`partial`/`skipped`/`blocked` head, or
//!   any non-head receipt no matter its own verdict, can never attest
//!   anything, structurally.
//! - **L2#2 (fake chain validation).** [`check_chain_integrity`] runs
//!   BEFORE topology resolution and closes the finding's own two payloads:
//!   a duplicate receipt `id`, a duplicate `hash_self`, or — the
//!   substantive one — a single local `hash_self` value claimed as
//!   `hash_prev` by more than one local receipt (a predecessor with
//!   multiple successors: either a genuine branch, or the finding's
//!   "forge `C.hash_self` to collide with an existing `hash_prev`" attack)
//!   is refused as a first-class [`ChainIntegrityDefect`], never silently
//!   resolved to a falsely-healthy single head. See "Why an ownership/
//!   multiplicity check, not cryptographic hash recomputation" below for
//!   why this module deliberately does NOT call
//!   [`ll_core::LatticeReceipt::compute_hash_self`] as a hard gate.
//! - **L2#3/L1#4 (stale-Fresh freshness gap).** A resolved head anchor's
//!   [`crate::anchor::Anchor::derivation_path`]/[`crate::anchor::Anchor::content_digest`]
//!   now name and hash the EXACT receipt file (repo-relative) that
//!   contributed the head — never the gate directory, and never a digest
//!   over only the declared `hash_self` string — so a later fiber's
//!   freshness re-derivation (re-read `derivation_path`, re-hash,
//!   compare) can actually detect drift in that file. Every read reaching
//!   that file goes through [`crate::repo::ReadCapability`], whose own
//!   `resolve_dir`/`read_file` walk the repository fd-relative,
//!   component-by-component, from one pinned root — this module never
//!   reconstructs or re-opens a raw path string, closing L1#4 structurally
//!   rather than by convention.
//! - **L4#3 (unbounded scan cost).** The old design scanned every
//!   vocabulary entry (potentially thousands of code anchors) against
//!   every document's full text, per gate, per `extract()` call — O(gates
//!   × vocabulary × bytes) with no ceiling. [`attestation_corpus`] bounds
//!   the text scanned per gate ([`MAX_ATTESTATION_EVIDENCE_ENTRIES`]
//!   entries, [`MAX_ATTESTATION_CORPUS_BYTES`] combined bytes);
//!   [`extract_identifier_tokens`] then tokenizes that bounded corpus
//!   exactly ONCE into a bounded token SET
//!   ([`MAX_ATTESTATION_TOKENS`]), and [`resolve_identifier_edge_targets`]
//!   only ever does `O(tokens × log(vocabulary))` `BTreeMap`/`BTreeSet`
//!   lookups — never a full substring scan of every vocabulary entry
//!   against every document.
//!
//! # Why an ownership/multiplicity check, not cryptographic hash
//! # recomputation
//!
//! [`ll_core::LatticeReceipt::compute_hash_self`] IS available, and a
//! naive reading of the finding's suggested fix ("recompute and verify
//! every `hash_self`") would call it as a hard gate. This module
//! deliberately does not, for a real, verified, ground-truth reason: every
//! committed `gates/receipts/**/*.json` receipt in this repository was
//! sealed by an EXTERNAL tool using its OWN, DIFFERENT canonicalization —
//! `gates/receipts/gate-ll-4/GATE-LL-4-0001-pass.json` self-documents this
//! exactly (`"hash_method": "sha256(hex) of json.dumps(this object minus
//! hash_self, indent=2, insertion-order, ensure_ascii=False, ...)"`), a
//! Python `json.dumps` insertion-order/indented form that structurally
//! disagrees with [`ll_core::LatticeReceipt::canonical_bytes_for_hash`]'s
//! `serde_json`-alphabetical/compact form — and, separately, the real
//! documents carry extension fields (`gate`, `phase`, `hash_method`) that
//! [`ll_core::LatticeReceipt`]'s own fixed field set silently drops on
//! parse. Recomputing via `ll_core`'s formula would therefore mismatch
//! EVERY real, legitimately-sealed receipt in this repository, always —
//! turning a targeted forgery-refusal into a blanket refusal of all real
//! attestation, which would silently break `tests/fixtures/killtest/
//! protocol_baselines.json`'s frozen `kt1` baseline (`gate-ll-4`/
//! `gate-ll-6` MUST attest `admit`) far more severely than the forgery
//! this fix exists to close. [`check_chain_integrity`]'s ownership/
//! multiplicity check is provably sufficient to close the finding's
//! ACTUAL described attack (see its own doc comment and this module's
//! `check_chain_integrity_reproduces_the_forged_hash_collision_attack`
//! test) without depending on agreement with a hashing tool this crate
//! never had access to and `ll-core` is off-limits to extend.
//!
//! # Read-only, fd-relative I/O
//!
//! Every read in this module is fd-relative and `O_NOFOLLOW`-guarded,
//! reached through two cooperating seams: receipt file CONTENT, and every
//! receipts-root/gate-directory listing this module actually ACTS on,
//! goes through [`crate::repo::ReadCapability`] (`cap.read_file`/
//! `cap.read_dir`); [`crate::fdio`]'s own bounded primitives
//! ([`crate::fdio::open_existing_dir_chain`]/[`crate::fdio::open_dir_at`]/
//! [`crate::fdio::read_dir_names_capped`]) run FIRST, directly, as a
//! bounded entry-count PRE-CHECK ahead of each `cap.read_dir` call — see
//! this module's own "H5b-cardinality hardening" doc section for why:
//! `ReadCapability::read_dir` has no entry-count ceiling of its own, and
//! `repo.rs` is a separate fiber's frozen, out-of-lease surface this
//! module cannot add one to, so a hostile, huge directory is refused at
//! the `fdio` pre-check, before `cap.read_dir` is ever reached. Both
//! seams are built on the identical mechanism (`fdio.rs` itself, which
//! exposes no write path at all), so reaching it directly for the
//! pre-check carries no capability risk `ReadCapability` itself does not
//! already carry — this is a variant of the same established idiom
//! [`crate::extract::code`]'s own fd-threaded tree walk already uses (that
//! module bypasses `ReadCapability` entirely for its listing; this one
//! gates it instead, to keep every actual datum flowing through the one
//! sealed capability). Neither seam ever resolves a raw path string
//! check-then-use: `receipts_root` is normalized to a
//! repository-root-RELATIVE path (e.g. `"gates/receipts"`) before either
//! seam ever sees it, and every enumeration/read walks component-by-
//! component from one pinned root fd. A symlink anywhere in the walk is
//! refused, never followed; `ReceiptExtractor` holds no writable handle of
//! any kind. `&`[`crate::repo::RepoAt`] itself (`repo.root()`, and the
//! git-plumbing [`verify_head_committed_at_head`]/[`build_code_vocabulary`]
//! calls) is reachable here — [`crate::extract::SurfaceExtractor::extract`]'s
//! sealed contract hands every extractor `&RepoAt` directly (see
//! `crate::extract`'s own "as-built amendment" doc); it carries no write
//! capability of its own either — [`RepoAt`] has no `write_file`/
//! `checkout`/`commit` method of any kind (a compile error, not merely a
//! runtime refusal — see that type's own doctest).
//!
//! # Schema acceptance: `lattice.receipt.v1` AND `fable.receipt.v1` (ground truth)
//!
//! [`ll_core::LatticeReceipt`] is `ll-core`'s own **designed** target
//! schema (`ll_core::LATTICE_RECEIPT_SCHEMA`, `"lattice.receipt.v1"`), and
//! this extractor tries that shape FIRST via
//! [`ll_core::parse_chain_json`]/[`ll_core::LatticeReceipt::from_json`].
//! But every real receipt actually committed under `gates/receipts/**/*.json`
//! in this repository carries `"schema": "fable.receipt.v1"` instead — the
//! vendored BASE contract `lattice.receipt.v1` extends field-for-field.
//! So this extractor accepts [`FABLE_RECEIPT_SCHEMA`] too — **additively**,
//! never replacing the original `lattice.receipt.v1` acceptance — via
//! [`parse_receipt_file`]'s fallback path, which deserializes the receipt
//! through this module's OWN [`LenientReceiptWire`] shape (never
//! `ll_core::LatticeReceipt`'s `Deserialize` impl directly) and checks the
//! `schema` field itself against [`is_accepted_schema`]. This fallback
//! deliberately does NOT re-apply `validate`'s OTHER checks (non-blank
//! `ts`/`actor`/`action`/evidence `kind`/`value`) — those are
//! `lattice.receipt.v1`-specific business rules layered on top of the
//! vendored base contract, not requirements `fable.receipt.v1` itself makes
//! (a real, ground-truth receipt — `gates/receipts/gate-ll-0/
//! GATE-LL-0-0001-pass.json` — carries a genuine `{"kind": "diff", "value":
//! ""}` evidence entry that IS valid `fable.receipt.v1` and would be
//! wrongly refused by importing the stricter rule). Every requirement
//! `fable.receipt.v1`'s own wire schema DOES make (required fields
//! present, `permission_class`/`verdict` enum-valid) is still enforced by
//! `serde`'s `Deserialize` impl. Anything satisfying neither schema, or
//! failing to deserialize at all, is reported as an honest
//! [`UltramapError::Parse`], never silently dropped.
//!
//! # Disclosed finding: 14/72 real receipts carry object-shaped `links`
//!
//! A separate, independently-verified real-data drift: 14 of the 72 real
//! `gates/receipts/**/*.json` files committed in this repository —
//! including, materially, BOTH `gates/receipts/gate-ll-4/
//! GATE-LL-4-0001-pass.json` and `gates/receipts/gate-ll-6/
//! GATE-LL-6-0001-pass.json` — declare `"links"` as an array of `{"kind":
//! ..., "value": ...}` OBJECTS, while `schemas/fable-receipt.schema.json`
//! and [`ll_core::LatticeReceipt::links`] both require a plain `array of
//! type: "string"`. `ll_core::LatticeReceipt` cannot deserialize this shape
//! at all, so this module's own [`LenientReceiptWire`]/[`LenientLink`]
//! fallback wire type accepts `links` in EITHER shape: a bare string
//! passes through verbatim; a `{kind, value}` object normalizes to the
//! single string `"kind:value"`. `#[serde(untagged)]` makes the choice
//! structurally, never a heuristic guess. See [`LenientLink::normalize`].
//!
//! # Disclosed finding: two non-receipt `.json` siblings
//!
//! Two further real, independently-verified defects: `gates/receipts/
//! gate-ll-ops/gate-rb-daemon-restart.json` is plain text under a `.json`
//! name — not JSON at all — and `gates/receipts/spike/
//! live-status-snapshot.json` is well-formed JSON carrying NONE of a
//! receipt's required fields. [`looks_like_a_receipt_document`] is a
//! narrow, principled pre-parse filter that excludes a `.json`-named file
//! from the chain-aggregation set when it does not even claim to be JSON,
//! or is JSON but carries no `"schema"` key at all — a document that DOES
//! carry a `"schema"` key naming an unrecognized value still reaches
//! [`parse_receipt_file`] and is still hard-refused there.
//!
//! # Live per-gate isolation and the `ChainFork` broken-chain state
//!
//! [`ReceiptExtractor::extract_gate`] is the mutable/live observer. It does
//! not interpret authority-bearing supersession: a gate whose current
//! working-tree receipts do not resolve to one topology head is reported as
//! `Ok(`[`GateOutcome::ChainBroken`]`)`, with a dedicated [`Anchor`] from
//! [`chain_fork_anchor`] or [`chain_integrity_violation_anchor`] and no edge.
//! That behavior remains intentionally unchanged so an uncommitted or locally
//! edited link can never alter authority selection. An unsafe symlink, real
//! I/O failure, or receipt-shaped-but-undeserializable document still hard-
//! fails the full live extraction call.
//!
//! # Committed supersession authority — operator-ratified Policy A
//!
//! On 2026-07-13 the operator explicitly ratified the generic predicate:
//! a receipt committed in the pinned Git snapshot, byte-exactly hash-valid,
//! and bound to the same gate may use an exact object-shaped
//! `{"kind":"supersedes","value":"<GATE-ID> [(annotation)]"}` link to
//! exclude only that exact target from **committed head candidacy**. This is
//! implemented solely in [`ReceiptExtractor::extract_committed`] through
//! [`reconcile_committed_supersessions`]; it never runs in the live path.
//!
//! The reducer preserves object-vs-string wire provenance via
//! [`CommittedRawLink`], verifies source and target before suppression, and
//! requires a strict uppercase gate plus four-digit serial grammar. Plain-
//! string claims, wrong-case reserved kinds, extra/duplicate members,
//! malformed or missing targets, cross-gate/self declarations, duplicate
//! declarations, multiple superseders, cycles, superseders that are also
//! suppressed, non-head superseders, and invalid participant hashes all fail closed with stable
//! `receipt-supersession/<defect>` errors. Explanatory annotations are
//! bounded and semantically inert; nested balanced parentheses are accepted
//! because the ratified corpus carries them.
//!
//! Suppression is a candidate-set overlay only. Before suppression, the
//! target's complete local predecessor lineage is verified. The target remains
//! in the complete corpus used by [`check_chain_integrity`] and
//! [`verify_local_chain_from_head`], so historical links remain verifiable —
//! materially, GATE-LL-8 may still name GATE-LL-9-0001 and the GATE-LL-SEAL
//! successor still verifies through its local 0001 predecessor. Construction
//! inputs are likewise not duplicate authority: GATE-LL-SPIKE keeps its four
//! unsealed inputs under `gates/receipts/spike/inputs/`, while only the sealed
//! `spike-chain.json` sits at direct gate depth and enters committed receipt
//! inventory. Duplicate direct IDs remain a hard integrity failure.
//!
//! # H4 hardening: unauthenticated evidence text may never mint an `Attests` edge
//!
//! A second live cross-family security review (post-P0 hardening pass,
//! `state/ultramap/` HIGH findings H4/H5b) found the SHO-closure design
//! above still had a real gap: [`resolve_chain_head`]'s topology check
//! proves a receipt is the local set's UNIQUE, unreferenced tip, but proves
//! NOTHING about whether that receipt's own bytes were ever sealed by
//! anything. A single new file — `{"schema":"fable.receipt.v1","verdict":
//! "pass","evidence":[{"kind":"note","value":"admit"}]}`, no `hash_self` at
//! all — trivially becomes a lone gate's unique, "healthy-looking" head and,
//! pre-this-fix, minted an `Exact` `Attests` edge to any real code anchor its
//! evidence happened to name. [`verify_local_chain_from_head`] closes this:
//! before [`ReceiptExtractor::extract_gate`] ever builds `edges` from a
//! resolved head's evidence, it walks the head's OWN `hash_self`, then every
//! LOCAL predecessor reachable by repeatedly resolving `hash_prev` against
//! another local receipt's `hash_self` (H4's own "verify the hash_prev
//! linkage where a predecessor exists"), verifying each one's `hash_self`
//! ACTUALLY recomputes over that receipt's own real bytes via
//! [`verify_receipt_hash_self`]. A missing, malformed, non-recomputing, or
//! structurally-unrecoverable `hash_self` anywhere in that local chain
//! refuses the WHOLE edge set for that head — `edges` stays empty, exactly
//! as it already does for a non-`Pass` verdict (see [`attestation_corpus`]).
//!
//! Three real, independently-verified canonicalizations recompute a real
//! `hash_self` in this repository (see [`verify_receipt_hash_self`]'s own
//! doc for the full method order):
//!
//! - **Method B**, tried first: [`ll_core::LatticeReceipt::compute_hash_self`]
//!   — `ll_core`'s OWN alphabetical/compact canonical form. This is exactly
//!   what [`ll_core::ReceiptChain::append`] seals every receipt with, so any
//!   receipt built through that real, already-shipped mechanism (this
//!   module's own `build_linked_chain` test helper included) verifies for
//!   free, with zero new I/O.
//! - **Method C**, tried second: order-preserving compact JSON over the
//!   exact raw object minus `hash_self`. This covers externally sealed chain
//!   arrays carrying extension fields (notably GATE-LL-SPIKE) that the base
//!   [`LatticeReceipt`] type intentionally does not model. The target object
//!   must match both receipt ID and stored hash exactly; ambiguity refuses.
//! - **Method A**, the final fallback: the REAL, on-disk minting recipe every
//!   committed `gates/receipts/**/*.json` receipt in this repository
//!   actually used (`gates/gate-ultramap.sh`'s `jq` recipe,
//!   `scripts/fable_chain.py`'s `json.dumps(indent=2, ensure_ascii=False)`
//!   recipe — both produce byte-identical 2-space-indented, insertion-order
//!   JSON with `hash_self` as the object's STRICT LAST key) —
//!   [`recover_unsealed_receipt_bytes`] recovers the exact bytes that recipe
//!   hashed via a purely textual operation (never a guess: a document that
//!   does not end in exactly this shape returns `None`, refused, never
//!   silently accepted), and this module's own dependency-free [`sha256`]
//!   (this crate carries neither a `sha2` dependency nor reachable access to
//!   `ll_core::hashutil::sha256_hex`, a private item — see [`sha256`]'s own
//!   doc) recomputes the digest. Empirically verified against every one of
//!   the 63 real, `hash_self`-bearing receipts currently committed under
//!   `gates/receipts/**/*.json` in this repository — 63/63 recompute
//!   correctly (0 false refusals) — by
//!   `real_repo_every_hash_self_bearing_receipt_recomputes_or_is_disclosed`.
//!
//! # Why the resolved head's `Anchor` identity never changes, win or lose
//!
//! An earlier draft of this fix routed an unverified head through a THIRD,
//! dedicated `GateOutcome` variant — a satellite disclosure `Anchor`,
//! mirroring [`chain_fork_anchor`]/[`chain_integrity_violation_anchor`]'s
//! own shape. That draft directly broke the FROZEN `tests/freshness_seed.rs`
//! keystone oracle: `receipt_seed_fixture_produces_exactly_one_anchor` (and
//! four sibling tests) require a uniquely-topology-resolved receipt gate to
//! produce EXACTLY one anchor, with a normalized_name/content_digest/
//! derivation_path formula that never depends on whether `hash_self`
//! happens to recompute — that frozen fixture's own receipts carry a
//! non-cryptographic placeholder `hash_self` (`"a".repeat(64)`, `"b".
//! repeat(64)`, ...) by design, predating this hardening pass, and per this
//! crate's own governing law a frozen oracle's assertions win over a
//! builder's preferred remediation shape (`memory/
//! feedback_frozen_artifact_can_become_the_defect.md`) — weakening or
//! reinterpreting that oracle is not this fiber's call to make. The shipped
//! fix therefore changes ONLY whether `edges` is populated; the resolved
//! head's `Anchor` — identity, `content_digest`, `derivation_path`,
//! `source_path`, `normalized_name` — is built EXACTLY as it was before this
//! hardening pass, in every case, verified or not. Disclosure of a refused
//! head happens via a loud `eprintln!` diagnostic at the refusal site (the
//! same non-silent-failure posture `tests/kill_test.rs`'s own
//! `extract_receipts_best_effort`/`dedupe_census_conflicting_anchors`
//! helpers already establish for an analogous "cannot change the return
//! shape, must not go quiet" tension) — a real, honest residual this
//! module's SEAL discloses rather than pretends is a first-class,
//! machine-checkable disclosure; a future fiber with authority to amend the
//! oracle could promote this to a dedicated finding type.
//!
//! # H5b hardening: bounded reads, bounded receipt count
//!
//! The same review's H5b: this module previously read every candidate
//! `*.json` file in a gate directory up to [`crate::fdio::
//! DEFAULT_MAX_READ_BYTES`] (16 MiB) each, with no ceiling at all on HOW
//! MANY files one gate directory's [`ReceiptExtractor::extract_gate`] call
//! would read — the crate-wide 64 KiB corpus-scan ceiling
//! ([`MAX_ATTESTATION_CORPUS_BYTES`]) only ever bounded the resolved HEAD's
//! evidence text, downstream of every file already having been fully
//! buffered. A hostile tree of many large `.json` siblings could therefore
//! exhaust memory before any cap meaningfully applied. Two independent
//! ceilings now close this, both enforced BEFORE/DURING the read rather
//! than after: [`MAX_RECEIPT_FILES_PER_GATE`] refuses (a real, disclosed
//! [`UltramapError::Io`], never a silently-truncated subset) a gate
//! directory carrying more candidate files than the real corpus's largest
//! (`gate-ll-0`, 44) generously allows for; [`MAX_RECEIPT_FILE_BYTES`]
//! replaces the crate-wide 16 MiB default with a receipt-appropriate 64 KiB
//! per-file ceiling — [`crate::fdio::read_file_no_follow`]'s own `take(N+1)`
//! peek-limit means this bounds a single hostile file's buffered memory
//! DURING the read itself, not after a full 16 MiB buffer already exists.
//!
//! # H5b-cardinality hardening: the count caps now fire DURING
//! # enumeration, plus a new gate-count ceiling
//!
//! A later live cross-family security review found H5b's own
//! [`MAX_RECEIPT_FILES_PER_GATE`] guard was checked too LATE to be the DoS
//! mitigation its own doc above describes: [`ReceiptExtractor::extract_gate`]
//! called [`crate::repo::ReadCapability::read_dir`] first (which has no
//! entry-count ceiling of its own — see [`crate::fdio::read_dir_names`]'s
//! own doc) and only compared `json_names.len()` against the cap
//! AFTERWARD, once every entry in the gate directory had already been
//! pushed into an unbounded `Vec<OsString>`. A gate directory carrying
//! millions of entries therefore exhausted memory materializing that one
//! listing before the cap ever had a chance to refuse anything — a
//! directory-CARDINALITY sibling of the file-BYTES gap H5b's own
//! `MAX_RECEIPT_FILE_BYTES`/[`crate::fdio::read_file_no_follow`] pairing
//! already closed for content. The SAME review found the receipts ROOT
//! itself ([`SurfaceExtractor::extract`]'s own top-level `cap.read_dir`
//! call, listing every GATE subdirectory) carried no count ceiling
//! whatsoever, not even a too-late one.
//!
//! Both close the same way, at the same primitive:
//! [`crate::fdio::read_dir_names_capped`] enumerates a directory's entries
//! bounded to a caller-supplied ceiling, refusing
//! ([`FdIoError`]-wrapped-as-[`UltramapError::Io`]) the INSTANT a
//! `(cap + 1)`th entry is observed — never after full, unbounded
//! materialization. [`crate::repo::ReadCapability::read_dir`] itself
//! cannot be given this ceiling (`repo.rs` is a separate fiber's frozen,
//! out-of-lease surface for this hardening pass), so this module runs
//! [`crate::fdio::read_dir_names_capped`] DIRECTLY as a bounded PRE-CHECK
//! ahead of BOTH listings, discarding that pre-check's own buffered names
//! once it succeeds: the actual [`Vec<OsString>`] each caller acts on is
//! still sourced through the unchanged `cap.read_dir` immediately
//! afterward — a hostile, huge directory is refused at the pre-check,
//! before `read_dir` is ever reached, while a legitimate, bounded one
//! falls through to `read_dir` for the real listing, preserving this
//! module's own invariant that every datum it admits is read through the
//! ONE sealed `ReadCapability` surface (see [`crate::fdio`]'s own
//! "Cardinality DoS hardening" doc section for how this compares to
//! [`crate::extract::code`]'s own fd-threaded tree walk, which instead
//! bypasses `ReadCapability` entirely for its listing). The pre-check
//! itself never resolves a raw path string:
//! [`SurfaceExtractor::extract`] pins `gates/receipts` itself EXACTLY
//! ONCE via [`crate::fdio::open_existing_dir_chain`], then threads that one
//! [`std::os::fd::OwnedFd`] into every [`ReceiptExtractor::extract_gate`]
//! call, which descends into its own gate subdirectory via
//! [`crate::fdio::open_dir_at`] against that SAME already-pinned fd —
//! L1#3 discipline, never a re-opened pathname. [`MAX_RECEIPT_GATES`] is
//! the new ceiling on how many gate subdirectories the receipts root
//! itself may carry — the real corpus's `gates/receipts` carries 15 today
//! (`gate-ll-0` .. `gate-ll-ops`, `gate-ultramap`, `spike`); this
//! generously covers any real receipts root while bounding a hostile
//! root's own gate COUNT, independently of how many files any one gate
//! carries. [`MAX_RECEIPT_FILES_PER_GATE`] is unchanged in VALUE but now
//! bounds the RAW directory listing (every entry, before the `.json`
//! filter runs) rather than only the post-filter count — strictly
//! generous still against the real corpus (`gate-ll-0`'s 44 receipts plus
//! at most one `STATUS.md`/`README.md`/`front-door-receipts.txt` sibling,
//! 46 total observed, comfortably under 256). Neither ceiling ever
//! silently truncates a listing to fit — exceeding either is a real,
//! disclosed [`UltramapError::Io`] refusal, the same posture H5b's own
//! per-file byte ceiling already established.
//!
//! # P0 hardening: committed-at-HEAD verification (a self-hash is
//! # integrity, never authentication)
//!
//! A THIRD live cross-family security review (post-P0-hardening, after the
//! H4/H5b pass above) accepted H4's `hash_self` verification as closing the
//! literal working-tree-drop payload it describes, but raised a deeper
//! HIGH: `hash_self` is an UNKEYED hash. Recomputing that a receipt's own
//! declared `hash_self` matches its own declared bytes proves the file is
//! INTERNALLY CONSISTENT — never that it was AUTHORIZED. Any actor who can
//! drop a file `gates/receipts/<gate>/evil.json` can just as easily compute
//! the correct unkeyed `hash_self` over their own malicious
//! `{"verdict":"pass","evidence":[{"kind":"note","value":"admit"}]}`
//! payload as a legitimate minting tool computes a real one — H4 alone
//! verifies the forgery is well-formed, never that it is real. Method B
//! ([`ll_core::LatticeReceipt::compute_hash_self`]) and Method A
//! ([`recover_unsealed_receipt_bytes`] + [`sha256`]) both hash bytes an
//! attacker fully controls; neither method involves a secret.
//!
//! The closable P0 fix mirrors `resolve::stamp_freshness`'s own
//! committed-digest fix (finding H3) at this attestation layer:
//! [`verify_head_committed_at_head`] now ADDITIONALLY requires the
//! resolved head's own origin file to be COMMITTED, not merely present on
//! disk — [`crate::repo::RepoAt::read_blob_at_head`] answers "what does
//! `HEAD` say these bytes are", and [`edges_for_verified_head`] now
//! refuses to mint any edge unless the working-tree bytes this extractor
//! actually read for the head's origin byte-for-byte match that committed
//! blob. This check runs ADDITIONALLY to, never in place of, H4's
//! `hash_self` verification — fail-closed on either defect independently.
//! An attacker who can only write to the working tree, never commit, can
//! no longer mint any `Attests`/`Receipts` edge no matter how
//! self-consistent their dropped (or locally-modified) file's `hash_self`
//! is: the working-tree-drop vector this finding's own literal payload
//! demonstrates is now structurally closed, not merely harder to exploit.
//! Exactly like H4, a refusal never changes the resolved head's own
//! `Anchor` — see "Why the resolved head's `Anchor` identity never
//! changes" below, which this hardening pass extends rather than
//! supersedes — and is disclosed via the same loud `eprintln!` posture,
//! never a silent downgrade.
//!
//! One deliberate, documented DIFFERENCE from `stamp_freshness`'s own use
//! of the identical git primitive: `stamp_freshness` treats "not tracked
//! at `HEAD`" as a legitimate, expected state for a generated derivation
//! source (the Just surface's `just --dump` artifact) and SKIPS its
//! committed-digest check rather than downgrading freshness. This module
//! does the OPPOSITE: "not tracked" for a receipt's own origin file IS the
//! attack this hardening closes, so [`verify_head_committed_at_head`]
//! REFUSES on exactly that outcome. The two calls answer different
//! questions over the same primitive — `stamp_freshness` asks "is this
//! stale", where an untracked generated artifact is a normal,
//! non-adversarial state; this module asks "is this authorized to
//! attest", where an untracked file is structurally indistinguishable from
//! an attacker's drop.
//!
//! # Honest residual: a COMMITTED forgery is out of P0 scope
//!
//! Committed-at-HEAD is NOT full authentication — it closes the practical,
//! low-cost working-tree-drop vector this finding's own payload
//! demonstrates, but it does not (and structurally cannot, without a keyed
//! primitive) stop an actor who can actually COMMIT a forged receipt
//! (compromised credentials, a merged change from a trusted-looking but
//! hostile source, a supply-chain compromise of the minting pipeline
//! itself). Closing THAT residual needs a keyed/signed primitive — an
//! HMAC or a real cryptographic signature over `hash_self`, verified
//! against a key this module has neither access to nor a mandate to
//! introduce — a standing, campaign-wide decision tracked outside this
//! fiber's lease, explicitly out of scope for this P0 hardening pass. This
//! module discloses, never hides, that residual: it closes the vector its
//! own finding actually describes (an unauthenticated, uncommitted drop),
//! not every conceivable attestation-forgery vector.
//!
//! # P0b hardening: committed-at-HEAD as a CANDIDACY filter, not merely a
//! # gate on the already-selected head (closing an attestation-suppression
//! # regression P0 itself introduced)
//!
//! A FOURTH live cross-family security review, run directly against P0's
//! own shipped fix above, found P0 closed the forgery vector it targeted
//! but opened a HIGH regression of its own: [`ReceiptExtractor::
//! extract_gate`] ran head SELECTION ([`resolve_chain_head`]) over EVERY
//! candidate receipt in a gate directory, committed or not, and only ran
//! [`verify_head_committed_at_head`] AFTERWARD, against whichever receipt
//! selection had already produced. [`resolve_chain_head`]'s own topology
//! rule excludes a receipt from tip-candidacy the instant ANY other local
//! receipt's `hash_prev` names its `hash_self` — a rule that, pre-this-fix,
//! trusted an UNCOMMITTED receipt's `hash_prev` exactly as much as a
//! committed one's. An attacker who can only write the working tree (never
//! commit — P0's own documented attacker model) could therefore drop a
//! single new file, `gates/receipts/<gate>/evil.json`, whose `hash_prev`
//! names the gate's real, committed, currently-attesting head's own
//! `hash_self`: nothing else locally names `evil.json`'s own `hash_self` as
//! a predecessor, so `evil.json` — not the real head — becomes the gate's
//! sole topology-selected candidate, demoting the real head out of
//! candidacy entirely (it is now "referenced as a predecessor", the exact
//! condition [`resolve_chain_head`] uses to exclude a tip). P0's own
//! committed-at-HEAD check then, correctly, refuses to mint any edge from
//! `evil.json` — but by then the real head was never even considered: the
//! gate's entire, LEGITIMATE, already-committed attestation set is
//! suppressed as collateral damage, not merely the forged one. Reproduced
//! live against this repository's own `gates/receipts/gate-ll-0/` (a
//! straight-line `hash_prev` chain of 44 committed receipts): appending one
//! more, uncommitted, self-consistently-sealed tip receipt (exactly the
//! shape a real `gate-ll-0.sh` run leaves in the working tree between "the
//! gate ran" and "the run was committed" — this repository's OWN
//! `gate-ll-0/GATE-LL-0-0044-pass.json` at the time of this finding is a
//! real, non-synthetic instance of exactly this shape) demoted the entire
//! chain's real head out of candidacy and dropped the live `ll-cli
//! ultramap audit` edge count from 11,864 to 9,420 — a whole gate's
//! evidence silently vanishing from the graph, with the audit itself
//! remaining reported green throughout. The judge's own words: "rejection
//! returns an empty edge set rather than restoring the committed head or
//! making the audit non-green ... prohibited graph shrinkage."
//!
//! The closing fix moves [`verify_head_committed_at_head`] EARLIER: from a
//! gate on the outcome of selection to a FILTER on eligibility for
//! selection itself. [`committed_eligibility`] computes, once per gate, for
//! every local receipt, whether its own origin file is committed-at-HEAD
//! (the identical [`verify_head_committed_at_head`] primitive P0 already
//! shipped — never a second, divergent check), and
//! [`resolve_chain_head_committed_first`] consumes that one vector, then —
//! whenever at least one
//! local receipt IS eligible — reruns topology-tip selection with BOTH the
//! candidate pool AND the `hash_prev`-based exclusion rule restricted
//! exclusively to eligible receipts. An ineligible receipt's `hash_prev`
//! can therefore never again exclude a committed receipt from candidacy
//! (closing the demotion this finding describes), and an ineligible
//! receipt itself can never win selection outright while ANY eligible
//! receipt exists in the same gate (closing the literal "evil.json wins
//! head-selection" shape the judge's own reproduction used). [`edges_for_
//! verified_head`]'s own [`verify_head_committed_at_head`] call on the
//! FINAL selected head remains, unchanged, as belt-and-braces defense in
//! depth — the two checks now share one primitive at two different points
//! in the same pipeline, never one replacing the other. When NO local
//! receipt is eligible at all (a gate nothing has ever been committed for
//! yet), this deliberately falls back to plain, unfiltered [`resolve_chain_
//! head`] over the WHOLE set: there is no genuinely-authoritative candidate
//! to prefer in that case, downstream committed-at-HEAD gating already,
//! correctly, refuses to mint any edge from whichever nominal head this
//! resolves to either way, and this fallback is what preserves this
//! module's own frozen "an uncommitted head's `Anchor` identity is
//! byte-identical to a committed twin's" invariant (see "Why the resolved
//! head's `Anchor` identity never changes" above, and
//! `p0_refusal_never_changes_the_resolved_heads_anchor_identity_or_digest`)
//! for the ordinary all-uncommitted case. Every ineligible receipt this
//! filter drops that WOULD otherwise have contended for the plain,
//! unfiltered topology tip (never a routine local predecessor — see
//! `p0_local_predecessor_being_uncommitted_never_blocks_a_committed_heads_
//! attestation`, unaffected by this pass, which stays silent) is still
//! loudly disclosed via the same non-silent `eprintln!` posture this
//! module's every other refusal already uses — suppression attempts remain
//! visible, they simply no longer suppress anyone ELSE's real evidence.
//! `check_chain_integrity`'s own duplicate-id/duplicate-hash/branching
//! ownership check is UNCHANGED by this pass and still runs over the FULL
//! receipt set — genuinely ambiguous topology (a real fork or cycle among
//! committed receipts) is a distinct, pre-existing concern this pass does
//! not extend or narrow.
//!
//! # As-built amendment (P1 pattern step: the `SnapshotSource` seam bridge)
//!
//! [`ReceiptExtractor::extract`] and [`ReceiptExtractor::extract_committed`]
//! now share one gate/file INVENTORY-and-BYTE-ACQUISITION core,
//! [`gather_receipt_documents`], that differs only in which
//! [`crate::extract::snapshot_source::SnapshotSource`] it reads
//! through — [`crate::extract::snapshot_source::WorkTreeSource`] (working
//! tree, fd-relative, `O_NOFOLLOW`) for `extract`, or
//! [`crate::extract::snapshot_source::HeadSource`] (the pinned `HEAD`
//! commit, via `git ls-tree`/`git cat-file`) for `extract_committed` —
//! mirroring `census.rs`'s/`just.rs`'s own `extract_*_core` bridge, at
//! receipt-corpus scale (MANY files across MANY gate subdirectories, rather
//! than one artifact). Every OTHER fiber this module owns — chain-integrity
//! ownership/multiplicity, committed-first head resolution
//! ([`resolve_chain_head_committed_first`]/[`resolve_chain_head_excluding`]),
//! the operator-ratified committed supersession reducer
//! ([`reconcile_committed_supersessions`]), H4/P0/P0b hash and
//! committed-at-HEAD verification, the code-vocabulary cross-reference
//! ([`build_code_vocabulary`], always read via `repo.read_blob_at_head`
//! regardless of which `source` a call came through — an ORTHOGONAL `HEAD`
//! read this module's own attestation-authority law always required, never
//! routed through `source`), and edge derivation — is completely
//! UNCHANGED, byte-for-byte, by this reroute: only the CHOICE OF WHERE the
//! gate/file names and their raw bytes come from moved.
//!
//! `receipts_root` stays repository-root-RELATIVE end to end — the exact
//! coordinate [`gather_receipt_documents`] resolves via
//! [`committed_receipts_root`] (now shared by both entry points; see delta
//! below) is the same one every emitted [`Anchor`]'s `source_path`/
//! `derivation_path` is built from (`gate_dir.display()`/
//! `head_origin.display()`), exactly as before this reroute.
//!
//! **Disclosed, fail-closed-only deltas** (mirroring `census.rs`'s/
//! `just.rs`'s own two-delta shape, plus two receipt-corpus-specific ones
//! [`gather_receipt_documents`]'s own doc describes in full):
//!
//! 1. *Live path, now equally strict on `receipts_root`.* `extract`
//!    previously normalized an out-of-repo-root `receipts_root` via a
//!    lenient `Cow` fallback that, in practice, always failed downstream
//!    anyway (`ReadCapability::read_dir`/`read_file` refuse an absolute
//!    path outright) — just later, and with a less specific error. `extract`
//!    now resolves `receipts_root` through the SAME strict
//!    [`committed_receipts_root`] check `extract_committed` already used,
//!    so both entry points refuse the identical class of input the same
//!    way, at the same point. Every production caller (`ll-cli`'s
//!    `root.join(...)`) always supplies an absolute, in-repo path, so this
//!    delta is unobservable in production.
//! 2. *Cardinality ceilings now count RECURSIVE leaf entries, unify onto
//!    one error variant, and (LIVE path only) can no longer see a
//!    genuinely EMPTY gate directory as consuming `MAX_RECEIPT_GATES`
//!    candidacy.* [`MAX_RECEIPT_GATES`]/[`MAX_RECEIPT_FILES_PER_GATE`]
//!    previously fired via a dedicated fd-relative pre-check
//!    (`crate::fdio::open_existing_dir_chain`/`open_dir_at`, now removed
//!    from this module entirely — its sole callers were the enumeration
//!    this reroute replaced) and reported [`UltramapError::Io`]; they now
//!    fire inside [`gather_receipt_documents`] itself and report
//!    [`UltramapError::Parse`] — the SAME variant this module's aggregate
//!    budget check ([`admit_committed_receipt_size`]) already used on BOTH
//!    paths, so every receipt-corpus ceiling now reports through one
//!    consistent variant rather than diverging by path. See
//!    [`gather_receipt_documents`]'s own doc for the full cardinality-count
//!    and empty-directory discussion (three tests updated to seed a real
//!    file per synthetic gate directory, rather than leaving it genuinely
//!    empty, so they continue to exercise this module's own ceiling
//!    meaningfully).
//! 3. *A symlink ANYWHERE beneath the receipts root is now refused, even a
//!    file this module's own business logic never reads.*
//!    [`crate::extract::snapshot_source::SnapshotSource::enumerate`] must
//!    classify every entry it walks (directory vs. leaf) to build its
//!    recursive listing, so it cannot selectively skip a symlink outside
//!    this module's read scope (a `STATUS.md`, say) the way the old,
//!    hand-rolled `.json`-filtered `cap.read_dir` listing could. Every
//!    symlink refusal this module already asserted for a RECEIPT-relevant
//!    path (a symlinked gate directory, a symlinked `.json` leaf) is
//!    unaffected — only the one test that asserted tolerant behavior for an
//!    explicitly out-of-trust-surface sibling now asserts the stricter,
//!    uniform refusal (`extract_refuses_a_symlinked_status_md_since_the_seam_refuses_any_symlink_in_its_walk`).
//! 4. *A plain, non-directory entry occupying a gate-NAME position is still
//!    a hard [`UltramapError::UnsafeTarget`] refusal*, now raised directly
//!    inside [`gather_receipt_documents`] the instant a one-component-deep
//!    leaf is observed, rather than via a failed `open_dir_at`
//!    directory-open attempt — the same outcome, reached one layer higher.
//!
//! Every delta above only ever turns a previously-accepted odd input into a
//! refusal (or changes which typed refusal a genuinely-refused input
//! receives), never the reverse — the receipt-specific SECURITY property
//! every prior hardening pass this module's doc chronicles established
//! (attestation forgery, hash authenticity, committed-at-HEAD candidacy) is
//! completely unchanged: every chain-integrity/supersession/H4/P0/P0b check
//! still runs, unmodified, over the identical bytes it always did.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use ll_core::{Evidence, LatticeReceipt, PermissionClass, ReceiptId, Verdict};
use serde::ser::{SerializeMap as _, SerializeSeq as _};
use serde::{Deserialize, Serialize};

use crate::anchor::{
    blake3_len_framed, content_digest_of_region, Anchor, AnchorId, AnchorKind, Confidence, Locator,
    Surface, VersionedSurface,
};
use crate::edge::{Edge, Provenance, Relation};
use crate::error::UltramapError;
use crate::extract::census::repo_relative_string;
use crate::extract::code::CodeExtractor;
use crate::extract::private::Sealed;
use crate::extract::snapshot_source::{HeadSource, SnapshotSource, WorkTreeSource};
use crate::extract::{Extraction, SurfaceExtractor};
use crate::repo::{ReadCapability, RepoAt};

/// The real, on-disk schema constant every committed
/// `gates/receipts/**/*.json` receipt in this repository actually carries
/// (ground truth — see this module's own "Schema acceptance" doc section).
/// This extractor accepts it ADDITIVELY alongside
/// [`ll_core::LATTICE_RECEIPT_SCHEMA`], never in place of it.
pub const FABLE_RECEIPT_SCHEMA: &str = "fable.receipt.v1";

/// Hard ceiling on how many `evidence[]` entries [`attestation_corpus`]
/// will ever scan from one gate's resolved head (L4#3). A real receipt
/// (ground truth: `GATE-LL-4-0001-pass.json`) carries ~24; this generously
/// covers any real receipt while bounding a pathological one.
const MAX_ATTESTATION_EVIDENCE_ENTRIES: usize = 512;

/// Hard ceiling on the TOTAL bytes of `evidence[].value` text
/// [`attestation_corpus`] will include from one gate's resolved head
/// (L4#3), summed across every scanned entry. An entry that would exceed
/// the remaining budget is skipped ENTIRELY, never byte-truncated
/// mid-string (truncation could itself manufacture or destroy a
/// word-boundary match unpredictably).
const MAX_ATTESTATION_CORPUS_BYTES: usize = 64 * 1024;

/// Hard ceiling on the number of DISTINCT identifier tokens
/// [`extract_identifier_tokens`] will ever extract from one gate's
/// attestation corpus (L4#3) — bounds
/// [`resolve_identifier_edge_targets`]'s vocabulary-lookup cost even for a
/// pathologically repetitive evidence corpus.
const MAX_ATTESTATION_TOKENS: usize = 4096;

/// Hard per-file byte ceiling [`ReceiptExtractor::extract_gate`] reads a
/// single `gates/receipts/<gate>/*.json` file up to, enforced DURING the
/// read itself (H5b — see this module's own "H5b hardening" doc section)
/// rather than after full buffering. Every real, committed receipt in this
/// repository is well under 9 KiB (`gate-ll-nav`, the largest, is 8,822
/// bytes); this generously covers any real receipt while bounding a single
/// hostile file's worst-case buffered memory far below
/// [`crate::fdio::DEFAULT_MAX_READ_BYTES`]'s crate-wide 16 MiB default,
/// which this extractor previously (and wrongly) used for every receipt
/// read regardless of how many siblings shared its gate directory.
const MAX_RECEIPT_FILE_BYTES: u64 = 64 * 1024;

/// Hard ceiling on the number of directory entries [`ReceiptExtractor::
/// extract_gate`] will ever enumerate directly inside one gate directory
/// (H5b, cardinality-hardened — see this module's own "H5b-cardinality
/// hardening" doc section). Enforced DURING enumeration itself via
/// [`crate::fdio::read_dir_names_capped`], BEFORE the `.json` filter ever
/// runs — bounds the RAW entry count, not merely the post-filter receipt
/// count, so a gate directory mixing receipts with a handful of ordinary
/// siblings (`STATUS.md`, `README.md`, `front-door-receipts.txt`) is still
/// covered by the same one ceiling. The real corpus's largest gate
/// directory (`gate-ll-0`) carries 44 receipt files plus at most one
/// non-JSON sibling (46 total entries observed across every real gate
/// directory today); this generously covers any real gate while bounding a
/// hostile directory's entry COUNT independently of
/// [`MAX_RECEIPT_FILE_BYTES`] above. Exceeded → a real, disclosed
/// [`UltramapError::Io`] refusal, never a silently truncated subset (a
/// truncated ledger looks like a clean one).
const MAX_RECEIPT_FILES_PER_GATE: usize = 256;

/// Hard ceiling on the number of GATE subdirectories [`SurfaceExtractor::
/// extract`] will ever enumerate directly inside the `gates/receipts` root
/// in one `extract()` call (H5b-cardinality hardening — see this module's
/// own doc section). Enforced DURING enumeration via [`crate::fdio::
/// read_dir_names_capped`], mirroring [`MAX_RECEIPT_FILES_PER_GATE`]'s own
/// discipline one level up. The real corpus's `gates/receipts` root
/// carries 15 gate subdirectories today (`gate-ll-0` .. `gate-ll-ops`,
/// `gate-ultramap`, `spike`); this generously covers any real receipts
/// root while bounding a hostile root's own gate COUNT, independently of
/// how many files any one gate carries. Exceeded → a real, disclosed
/// [`UltramapError::Io`] refusal, never a silently truncated subset.
const MAX_RECEIPT_GATES: usize = 4096;

/// Surface-wide ceilings for committed receipt ingestion. Per-file/per-gate
/// limits alone multiply to an impractical worst case, so these bounds cap
/// retained objects and bytes before insertion into the committed corpus.
const MAX_TOTAL_RECEIPT_FILES: usize = 16_384;
const MAX_TOTAL_RECEIPT_BYTES: u64 = 64 * 1024 * 1024;

/// Walks `gates/receipts/<gate>/` chains and emits one
/// [`AnchorKind::ReceiptChainHead`] anchor per gate directory that carries
/// at least one parseable receipt (plus the `Receipts`/`Attests` edges the
/// resolved, verified head's own structured evidence names). See the
/// module doc for the full contract.
#[derive(Debug, Clone)]
pub struct ReceiptExtractor {
    /// The `gates/receipts` directory this extractor reads from,
    /// repository-root-RELATIVE (typically `"gates/receipts"` in
    /// production) — [`crate::repo::ReadCapability`]'s read methods refuse
    /// an absolute or `..`-escaping path outright.
    receipts_root: PathBuf,
}

/// One gate directory's independent extraction outcome. [`ReceiptExtractor::
/// extract_gate`] returning any of these three variants is always `Ok` — a
/// genuine defect this module still refuses (an unsafe symlink, an I/O
/// failure, or a receipt-shaped-but-undeserializable document) is a real
/// `Err` instead.
#[derive(Debug)]
enum GateOutcome {
    /// The directory is genuinely absent, or carries no receipt-shaped
    /// `*.json` file at all — contributes nothing to the surface, not a
    /// defect.
    NoReceipts,
    /// Exactly one unambiguous, integrity-verified chain head was found.
    /// `1` carries its anchor; `2` carries its derived `Receipts`/
    /// `Attests` edge pairs (possibly empty, if no identifier reference
    /// matched anything, or the head's verdict was not `Pass`).
    Resolved(Anchor, Vec<Edge>),
    /// This gate's receipt-shaped documents do NOT resolve to a UNIQUE,
    /// integrity-verified chain head (a topology fork/cycle, or an
    /// ownership defect — duplicate id, duplicate hash, or a branching
    /// predecessor) — a dedicated, first-class broken-chain anchor.
    /// Never carries any edge: a broken chain never attests anything.
    ChainBroken(Anchor),
}

impl Sealed for ReceiptExtractor {}

impl ReceiptExtractor {
    /// Builds a [`ReceiptExtractor`] rooted at `receipts_root`
    /// (repository-root-relative — see this type's own field doc).
    /// Read-only: this struct holds no writable handle, and
    /// [`SurfaceExtractor::extract`] never creates, modifies, or deletes
    /// anything under it. Its internal [`CodeExtractor`] cross-reference
    /// (see [`build_code_vocabulary`]) derives exclusively from `extract`'s
    /// pinned commit — never from mutable working-tree Code and never stored
    /// here.
    #[must_use]
    pub fn new(receipts_root: PathBuf) -> Self {
        Self { receipts_root }
    }

    /// Extracts receipt gates exclusively from JSON blobs in the pinned
    /// commit, via [`crate::extract::snapshot_source::HeadSource`] (see this
    /// module's own "as-built amendment (P1 pattern step..." doc). Gate/file
    /// inventories and bytes come from Git objects; mutable, missing, or
    /// untracked working-tree paths cannot add or suppress an anchor or edge.
    ///
    /// # Errors
    ///
    /// Returns [`UltramapError`] for unsafe configured paths, malformed or
    /// over-budget committed inventories/documents, Git failures, or receipt
    /// integrity/derivation failures.
    pub fn extract_committed(&self, repo: &RepoAt) -> Result<Extraction, UltramapError> {
        let cap = repo.open_read_capability()?;
        let root = committed_receipts_root(&self.receipts_root, repo.root())?;
        let by_gate = gather_receipt_documents(&self.receipts_root, repo.root(), &HeadSource::new(repo))?;
        let vocabulary = build_code_vocabulary(repo)?;
        let mut anchors = Vec::new();
        let mut edges = Vec::new();
        for (gate, mut documents) in by_gate {
            documents.sort_by(|left, right| left.0.cmp(&right.0));
            match extract_committed_gate(&cap, &root, &gate, documents, &vocabulary)? {
                GateOutcome::NoReceipts => {}
                GateOutcome::Resolved(anchor, gate_edges) => {
                    anchors.push(anchor);
                    edges.extend(gate_edges);
                }
                GateOutcome::ChainBroken(anchor) => {
                    return Err(UltramapError::Parse {
                        surface: "receipt".to_string(),
                        path: anchor.source_path().to_string(),
                        reason: "committed receipt chain is broken or ambiguous; refusing an edge-free audit authority anchor".to_string(),
                    });
                }
            }
        }
        Ok(Extraction::new(anchors, edges, Vec::new(), cap.head().clone()))
    }

    /// Extracts a single gate subdirectory's independent outcome (see
    /// [`GateOutcome`]). Aggregates every receipt-shaped `*.json` file the
    /// directory contains into one receipt set, runs
    /// [`check_chain_integrity`] over that set, resolves the unique head
    /// via [`resolve_chain_head_committed_first`] (P0b hardening — a
    /// committed-at-HEAD-eligibility-FILTERED head selection, never the
    /// bare [`resolve_chain_head`] topology rule alone; see this module's
    /// own "P0b hardening" doc section), then — for a verified UNIQUE head
    /// only — derives its `Receipts`/`Attests` edges from `vocabulary` via
    /// [`attestation_corpus`]/[`extract_identifier_tokens`]/
    /// [`resolve_identifier_edge_targets`], gated on BOTH H4's `hash_self`
    /// verification AND P0's [`verify_head_committed_at_head`] check (see
    /// [`edges_for_verified_head`] and this module's own "P0 hardening"
    /// doc section — `repo` exists on this signature solely to reach that
    /// check, both here and in the P0b candidacy filter). Returns `Err`
    /// ONLY for a genuine per-gate defect unrelated to head-resolution
    /// ambiguity (an unsafe symlink, an I/O failure, or a
    /// receipt-shaped-but-undeserializable document).
    ///
    /// `documents` is this gate's already-gathered `(origin, bytes)` set —
    /// every `.json`-named, exactly-two-components-deep entry
    /// [`gather_receipt_documents`] observed for `gate_name`, sorted
    /// ascending by origin path, read exclusively through this call's own
    /// [`crate::extract::snapshot_source::SnapshotSource`] (see this
    /// module's own "as-built amendment (P1 pattern step..." doc). This
    /// function itself performs no enumeration or read of its own — an
    /// empty `documents` is this gate's honest "nothing here" outcome.
    fn extract_gate(cap: &ReadCapability, receipts_root: &Path, gate_name: &str, mut documents: Vec<(PathBuf, Vec<u8>)>, vocabulary: &CodeVocabulary, repo: &RepoAt) -> Result<GateOutcome, UltramapError> {
        let gate_dir = receipts_root.join(gate_name);
        if documents.is_empty() {
            return Ok(GateOutcome::NoReceipts);
        }
        documents.sort_by(|left, right| left.0.cmp(&right.0));

        let mut receipts: Vec<LatticeReceipt> = Vec::new();
        let mut origins: Vec<PathBuf> = Vec::new();
        let mut file_bytes: BTreeMap<PathBuf, Vec<u8>> = BTreeMap::new();

        for (origin, bytes) in documents {
            let text = String::from_utf8(bytes.clone()).map_err(|err| UltramapError::Parse {
                surface: "receipt".to_string(),
                path: origin.display().to_string(),
                reason: format!("invalid utf-8: {err}"),
            })?;
            if !looks_like_a_receipt_document(&text) {
                // Never claimed receipt-hood in any schema -- excluded,
                // not fatal.
                continue;
            }
            let parsed = parse_receipt_file(&text).map_err(|reason| UltramapError::Parse {
                surface: "receipt".to_string(),
                path: origin.display().to_string(),
                reason,
            })?;
            for _ in &parsed {
                origins.push(origin.clone());
            }
            receipts.extend(parsed);
            file_bytes.insert(origin, bytes);
        }

        if receipts.is_empty() {
            return Ok(GateOutcome::NoReceipts);
        }

        // L4 round-5 fix: integrity runs over the committed subset selection
        // will also consider (see `committed_subset_for_integrity`), never the
        // committed+uncommitted union, so an uncommitted receipt cannot trip
        // `ChainBroken` to suppress a gate's real, committed attestations.
        let eligible = committed_eligibility(&origins, &file_bytes, repo)?;
        let integrity_receipts = committed_subset_for_integrity(&receipts, &eligible);
        if let Err(defect) = check_chain_integrity(&integrity_receipts) {
            return Ok(GateOutcome::ChainBroken(chain_integrity_violation_anchor(
                cap,
                &gate_dir,
                gate_name,
                &integrity_receipts,
                defect,
            )));
        }

        // P0b hardening (see this module's own "P0b hardening" doc
        // section): committed-at-HEAD eligibility is now a FILTER on
        // candidacy, not merely a gate applied afterward to whichever
        // receipt selection already produced -- closes the attestation-
        // suppression regression a plain `resolve_chain_head` call over the
        // unfiltered set would otherwise reintroduce.
        let head = match resolve_chain_head_committed_first(&receipts, &origins, &eligible, gate_name) {
            HeadResolution::Broken { candidates } => {
                return Ok(GateOutcome::ChainBroken(chain_fork_anchor(cap, &gate_dir, gate_name, &candidates)));
            }
            HeadResolution::Unique(head) => head,
        };

        // By IDENTITY, never by `id` (SHO lens-3 round-5 HIGH). `head` is a
        // borrow INTO `receipts` returned by the resolver, so pointer identity
        // names the EXACT receipt selected. A by-`id` lookup
        // (`position(|r| r.id == head.id)`) would bind to the FIRST receipt
        // sharing that id — and an attacker who drops an UNCOMMITTED receipt
        // duplicating a committed head's `id` (e.g. alphabetically-earlier
        // `evil.json` vs `head.json`) would thereby rebind `head_origin` to the
        // uncommitted file, failing the committed-at-HEAD check below and
        // SUPPRESSING the real head's whole attestation. Identity is immune.
        let head_index = receipts.iter().position(|r| std::ptr::eq(r, head)).unwrap_or(0);
        let head_origin = origins.get(head_index).cloned().unwrap_or_else(|| gate_dir.clone());
        let head_bytes: &[u8] = file_bytes.get(&head_origin).map_or(&[], Vec::as_slice);

        let module_path = gate_dir.display().to_string();
        let locator = Locator {
            surface: Surface::Versioned(VersionedSurface::Receipt),
            module_path: module_path.clone(),
            normalized_name: gate_name.to_string(),
            kind: AnchorKind::ReceiptChainHead {
                gate: gate_name.to_string(),
            },
        };
        let token = cap.derivation_token();
        let anchor = Anchor::new(
            locator,
            Confidence::Exact,
            module_path,
            None,
            // The crate-wide raw-bytes content-digest rule (see
            // `crate::anchor::content_digest_of_region`'s own doc): a PLAIN
            // (never length-framed) BLAKE3 hash of the origin file's exact
            // bytes -- `blake3_len_framed` remains correct for AnchorId/
            // AnchorKind identity framing elsewhere in this crate, but a
            // length-framed digest here could never be reproduced by
            // `resolve.rs::stamp_freshness`'s re-derivation, which only
            // ever has the raw bytes to hash.
            content_digest_of_region(head_bytes, None),
            cap.head().clone(),
            Provenance::ReceiptChain,
            head_origin.display().to_string(),
            None,
            &token,
        );
        let anchor_id = anchor.id();

        // H4 + P0 hardening (see this module's own "H4 hardening"/"P0
        // hardening" doc sections): an `Attests`/`Receipts` edge is the
        // strongest authority this crate emits, so `edges_for_verified_head`
        // gates the WHOLE edge set on BOTH the head's own `hash_self` (and
        // every LOCAL predecessor's) cryptographically verifying AND the
        // head's own origin file being committed at `HEAD`, unmodified.
        let edges = edges_for_verified_head(gate_name, &receipts, &origins, &file_bytes, head_index, head, anchor_id, vocabulary, repo, &eligible)?;

        Ok(GateOutcome::Resolved(anchor, edges))
    }
}

/// Accounts for one committed receipt before it is retained in memory.
fn admit_committed_receipt_size(
    total_files: &mut usize,
    total_bytes: &mut u64,
    incoming_bytes: u64,
    path: &str,
) -> Result<(), UltramapError> {
    let next_files = total_files.saturating_add(1);
    let next_bytes = total_bytes.saturating_add(incoming_bytes);
    if next_files > MAX_TOTAL_RECEIPT_FILES || next_bytes > MAX_TOTAL_RECEIPT_BYTES {
        return Err(UltramapError::Parse {
            surface: "receipt".to_string(),
            path: path.to_string(),
            reason: format!(
                "committed receipt corpus exceeds aggregate ceilings ({MAX_TOTAL_RECEIPT_FILES} files / {MAX_TOTAL_RECEIPT_BYTES} bytes)"
            ),
        });
    }
    *total_files = next_files;
    *total_bytes = next_bytes;
    Ok(())
}

/// Converts the configured receipts root to a safe repository-relative path.
fn committed_receipts_root(path: &Path, repo_root: &Path) -> Result<PathBuf, UltramapError> {
    let relative = if path.is_absolute() {
        repo_relative_string(path, repo_root).map(PathBuf::from)
    } else {
        Some(path.to_path_buf())
    };
    let relative = relative.ok_or_else(|| UltramapError::Io {
        path: path.display().to_string(),
        reason: "committed receipts root must be inside the pinned repository root".to_string(),
    })?;
    if relative.as_os_str().is_empty()
        || relative.components().any(|component| {
            matches!(
                component,
                std::path::Component::ParentDir | std::path::Component::RootDir | std::path::Component::Prefix(_)
            )
        })
    {
        return Err(UltramapError::Io {
            path: path.display().to_string(),
            reason: "committed receipts root must be a non-empty safe repository-relative path".to_string(),
        });
    }
    Ok(relative)
}

/// Repository-root-relative gate/file inventory this extractor reads,
/// gathered EXCLUSIVELY through `source` — both which files exist
/// ([`SnapshotSource::enumerate`]) and their bytes ([`SnapshotSource::read`])
/// — never a raw filesystem walk or git-plumbing call of its own. Mirrors
/// `census.rs`'s/`just.rs`'s own `SnapshotSource` seam bridge (see this
/// module's own "as-built amendment (P1 pattern step..." doc) at
/// receipt-corpus scale: MANY files across MANY gate subdirectories, rather
/// than one artifact.
///
/// Groups every entry `source.enumerate(receipts_root)` returns by its gate
/// (the first path component beneath the resolved root) and, within each
/// gate, retains only entries EXACTLY two components deep (`<gate>/<file>`)
/// whose leaf is `.json`-named — a deeper entry (e.g. GATE-LL-SPIKE's
/// `spike/inputs/*.json` construction inputs) is silently excluded from the
/// returned document set, matching this module's own long-standing
/// "construction inputs are not duplicate authority" invariant; a
/// SHALLOWER one (a leaf sitting directly where a gate DIRECTORY belongs)
/// is a structural violation this module has always refused hard (see the
/// [`UltramapError::UnsafeTarget`] refusal below).
///
/// Re-applies EVERY ceiling this module owns IN-CORE, after
/// `source.enumerate`/`source.read` return: [`SnapshotSource`]'s own bound
/// ([`WorkTreeSource`]'s generic per-directory/aggregate-path recursion
/// ceiling; [`HeadSource`]'s underlying git-tree ceiling) protects the SEAM
/// itself from a pathological tree, but knows nothing about this receipt
/// corpus's own tighter, receipt-specific numbers ([`MAX_RECEIPT_GATES`]/
/// [`MAX_RECEIPT_FILES_PER_GATE`]/[`MAX_RECEIPT_FILE_BYTES`]/
/// [`MAX_TOTAL_RECEIPT_FILES`]/[`MAX_TOTAL_RECEIPT_BYTES`]) — a hostile
/// receipts root that stays under the seam's own generic ceiling but over
/// one of THESE would otherwise silently slip through.
///
/// # Disclosed, fail-closed-only deltas (mirroring `census.rs`'s/`just.rs`'s
/// # own two-delta shape)
///
/// 1. **Cardinality caps now count RECURSIVE leaf entries, not merely
///    direct children.** [`MAX_RECEIPT_FILES_PER_GATE`] previously bounded
///    only a gate directory's DIRECT children (H5b-cardinality hardening);
///    it now bounds every leaf `source.enumerate` observes ANYWHERE beneath
///    that gate, at any depth — strictly MORE inclusive (a nested flood a
///    prior direct-listing-only cap could never see is now caught too),
///    never less. The one narrow exception — structurally inherent, not a
///    regression — is a directory that is GENUINELY EMPTY (no leaf anywhere
///    beneath it): git cannot commit an empty tree at all, so this only
///    ever differs on the LIVE (working-tree) path, where an all-empty
///    gate-directory flood is no longer caught by this module's own
///    receipt-specific [`MAX_RECEIPT_GATES`]/[`MAX_RECEIPT_FILES_PER_GATE`]
///    ceilings (an empty directory produces zero enumerable signal to
///    count), only by [`WorkTreeSource`]'s own generic, still-finite,
///    still-disclosed per-directory/aggregate recursion ceiling. Three
///    tests were updated to seed each synthetic gate directory with one
///    small file (rather than leaving it genuinely empty) so they continue
///    to exercise THIS module's own ceiling meaningfully, rather than
///    trivially passing for the wrong reason.
/// 2. **A plain, non-directory entry occupying a gate-NAME position is a
///    hard [`UltramapError::UnsafeTarget`] refusal**, exactly as before
///    (previously surfaced via a failed `open_dir_at` directory-open
///    attempt; now raised directly here the instant this function observes
///    a one-component-deep leaf — [`SnapshotSource::enumerate`] itself
///    would otherwise silently admit it as an ordinary leaf file, which
///    this module's own schema (`<gate-directory>/<receipt-file>.json`,
///    never a bare file directly under the receipts root) has never
///    accepted).
///
/// # Errors
///
/// Returns [`UltramapError::Io`] if `receipts_root` does not resolve to a
/// safe, non-empty repository-root-relative coordinate, if a gate/file path
/// component is not valid UTF-8, or if any ceiling above is exceeded.
/// Returns [`UltramapError::UnsafeTarget`] for a one-component-deep leaf
/// (delta 2 above). Propagates whatever `source.enumerate`/`source.read`
/// themselves return for a genuine read/symlink failure.
type ReceiptDocumentsByGate = BTreeMap<String, Vec<(PathBuf, Vec<u8>)>>;

fn gather_receipt_documents(
    receipts_root: &Path,
    repo_root: &Path,
    source: &dyn SnapshotSource,
) -> Result<ReceiptDocumentsByGate, UltramapError> {
    let root = committed_receipts_root(receipts_root, repo_root)?;
    let root_str = root.to_str().ok_or_else(|| UltramapError::Io {
        path: root.display().to_string(),
        reason: "receipts root is not valid UTF-8".to_string(),
    })?;
    let entries = source.enumerate(root_str)?;

    // Pass 1: raw cardinality. Every observed leaf, at ANY depth beneath its
    // gate, counts toward that gate's own MAX_RECEIPT_FILES_PER_GATE
    // ceiling (delta 1 above); the number of DISTINCT gates observed counts
    // toward MAX_RECEIPT_GATES. A one-component-deep leaf (delta 2 above)
    // refuses immediately.
    let mut raw_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for entry in &entries {
        let relative = Path::new(entry).strip_prefix(&root).map_err(|err| UltramapError::Parse {
            surface: "receipt".to_string(),
            path: entry.clone(),
            reason: format!("receipt entry escaped its configured root: {err}"),
        })?;
        let mut components = relative.components();
        let Some(gate_component) = components.next() else { continue };
        if components.next().is_none() {
            return Err(UltramapError::UnsafeTarget { path: entry.clone() });
        }
        let gate = gate_component.as_os_str().to_str().ok_or_else(|| UltramapError::Parse {
            surface: "receipt".to_string(),
            path: entry.clone(),
            reason: "gate directory name is not valid UTF-8".to_string(),
        })?;
        let gate_is_new = !raw_counts.contains_key(gate);
        if gate_is_new && raw_counts.len() >= MAX_RECEIPT_GATES {
            return Err(UltramapError::Parse {
                surface: "receipt".to_string(),
                path: root.display().to_string(),
                reason: format!("receipt gate count exceeds the {MAX_RECEIPT_GATES}-gate ceiling"),
            });
        }
        let count = raw_counts.entry(gate).or_insert(0);
        *count += 1;
        if *count > MAX_RECEIPT_FILES_PER_GATE {
            return Err(UltramapError::Parse {
                surface: "receipt".to_string(),
                path: root.join(gate).display().to_string(),
                reason: format!("receipt count exceeds the per-gate ceiling of {MAX_RECEIPT_FILES_PER_GATE}"),
            });
        }
    }

    // Pass 2: build the qualifying (`<gate>/<file>.json`, exactly two
    // components deep) document set, reading bytes exclusively through
    // `source`, re-applying the remaining per-file/aggregate ceilings.
    let mut by_gate: BTreeMap<String, Vec<(PathBuf, Vec<u8>)>> = BTreeMap::new();
    let mut total_files = 0_usize;
    let mut total_bytes = 0_u64;
    for entry in entries {
        let relative = Path::new(&entry).strip_prefix(&root).map_err(|err| UltramapError::Parse {
            surface: "receipt".to_string(),
            path: entry.clone(),
            reason: format!("receipt entry escaped its configured root: {err}"),
        })?;
        let mut components = relative.components();
        let (Some(gate_component), Some(file_component), None) = (components.next(), components.next(), components.next()) else {
            continue;
        };
        if !is_json_file(file_component.as_os_str()) {
            continue;
        }
        let gate = gate_component.as_os_str().to_str().ok_or_else(|| UltramapError::Parse {
            surface: "receipt".to_string(),
            path: entry.clone(),
            reason: "gate directory name is not valid UTF-8".to_string(),
        })?;
        let Some(bytes) = source.read(&entry)? else {
            // Vanished between enumerate and read: a benign race, never a
            // fabricated receipt.
            continue;
        };
        let byte_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if byte_len > MAX_RECEIPT_FILE_BYTES {
            return Err(UltramapError::Parse {
                surface: "receipt".to_string(),
                path: entry.clone(),
                reason: format!("receipt file exceeds the maximum supported {MAX_RECEIPT_FILE_BYTES} bytes"),
            });
        }
        admit_committed_receipt_size(&mut total_files, &mut total_bytes, byte_len, &entry)?;
        by_gate.entry(gate.to_string()).or_default().push((PathBuf::from(entry), bytes));
    }
    Ok(by_gate)
}

/// Parses and resolves one gate from immutable committed document bytes.
fn extract_committed_gate(
    cap: &ReadCapability,
    receipts_root: &Path,
    gate_name: &str,
    documents: Vec<(PathBuf, Vec<u8>)>,
    vocabulary: &CodeVocabulary,
) -> Result<GateOutcome, UltramapError> {
    let gate_dir = receipts_root.join(gate_name);
    let mut receipts = Vec::new();
    let mut committed_metadata = Vec::new();
    let mut origins = Vec::new();
    let mut file_bytes = BTreeMap::new();
    for (origin, bytes) in documents {
        let text = String::from_utf8(bytes.clone()).map_err(|err| UltramapError::Parse {
            surface: "receipt".to_string(),
            path: origin.display().to_string(),
            reason: format!("invalid utf-8: {err}"),
        })?;
        if !looks_like_a_receipt_document(&text) {
            continue;
        }
        let parsed = parse_committed_receipt_file(&text).map_err(|reason| UltramapError::Parse {
            surface: "receipt".to_string(),
            path: origin.display().to_string(),
            reason,
        })?;
        for (receipt, metadata) in parsed {
            receipts.push(receipt);
            committed_metadata.push(metadata);
            origins.push(origin.clone());
        }
        file_bytes.insert(origin, bytes);
    }
    if receipts.is_empty() {
        return Ok(GateOutcome::NoReceipts);
    }
    // Every document in this path was inventoried and read from the pinned
    // commit. Selection and integrity therefore operate directly on that
    // immutable set; no working-tree eligibility concept participates.
    if let Err(defect) = check_chain_integrity(&receipts) {
        return Err(UltramapError::Parse {
            surface: "receipt".to_string(),
            path: gate_dir.display().to_string(),
            reason: format!("committed receipt chain integrity failure: {defect:?}"),
        });
    }
    // Operator-ratified authority policy A (2026-07-13): an exact object-
    // shaped `links:supersedes` declaration may remove its target from
    // COMMITTED head candidacy only after both receipts are hash-valid,
    // committed at the pinned HEAD by construction, and bound to this same
    // gate. The complete receipt set remains intact for ownership, hash, and
    // predecessor verification; live extraction never calls this reducer.
    let suppressed = reconcile_committed_supersessions(
        gate_name,
        &receipts,
        &committed_metadata,
        &origins,
        &file_bytes,
    )
    .map_err(|defect| UltramapError::Parse {
        surface: "receipt".to_string(),
        path: gate_dir.display().to_string(),
        reason: format!("receipt-supersession/{}", defect.wire()),
    })?;
    let head = match resolve_chain_head_excluding(&receipts, &suppressed) {
        HeadResolution::Broken { candidates } => {
            return Err(UltramapError::Parse {
                surface: "receipt".to_string(),
                path: gate_dir.display().to_string(),
                reason: format!(
                    "committed receipt chain has no unique head ({} candidates); refusing ambiguous authority",
                    candidates.len()
                ),
            });
        }
        HeadResolution::Unique(head) => head,
    };
    let head_index = receipts.iter().position(|receipt| std::ptr::eq(receipt, head)).unwrap_or(0);
    let head_origin = origins.get(head_index).cloned().unwrap_or_else(|| gate_dir.clone());
    let head_bytes = file_bytes.get(&head_origin).map_or(&[][..], Vec::as_slice);
    let module_path = gate_dir.display().to_string();
    let locator = Locator {
        surface: Surface::Versioned(VersionedSurface::Receipt),
        module_path: module_path.clone(),
        normalized_name: gate_name.to_string(),
        kind: AnchorKind::ReceiptChainHead { gate: gate_name.to_string() },
    };
    let anchor = Anchor::new(
        locator,
        Confidence::Exact,
        module_path,
        None,
        content_digest_of_region(head_bytes, None),
        cap.head().clone(),
        Provenance::ReceiptChain,
        head_origin.display().to_string(),
        None,
        &cap.derivation_token(),
    );
    let edges = edges_for_pinned_head(
        gate_name,
        &receipts,
        &origins,
        &file_bytes,
        head_index,
        head,
        anchor.id(),
        vocabulary,
    )?;
    Ok(GateOutcome::Resolved(anchor, edges))
}

/// Derives edges for a head selected exclusively from pinned committed
/// documents. Local hash integrity still gates authority; committed-origin
/// re-verification is unnecessary because this path never admitted a live
/// origin in the first place.
#[allow(clippy::too_many_arguments)]
fn edges_for_pinned_head(
    gate_name: &str,
    receipts: &[LatticeReceipt],
    origins: &[PathBuf],
    file_bytes: &BTreeMap<PathBuf, Vec<u8>>,
    head_index: usize,
    head: &LatticeReceipt,
    anchor_id: AnchorId,
    vocabulary: &CodeVocabulary,
) -> Result<Vec<Edge>, UltramapError> {
    let eligible = vec![true; receipts.len()];
    if let Err(defect) = verify_local_chain_from_head(receipts, origins, file_bytes, head_index, &eligible) {
        return Err(UltramapError::Parse {
            surface: "receipt".to_string(),
            path: origins.get(head_index).map_or_else(|| gate_name.to_string(), |path| path.display().to_string()),
            reason: format!(
                "committed receipt head '{}' failed hash_self verification ({defect:?}); refusing false-green authority",
                head.id.as_str()
            ),
        });
    }
    let corpus = attestation_corpus(head);
    let tokens = extract_identifier_tokens(&corpus);
    let mut edges = Vec::new();
    for target_id in resolve_identifier_edge_targets(&tokens, vocabulary) {
        edges.push(Edge::new(anchor_id, target_id, Relation::Receipts, Provenance::ReceiptChain)?);
        edges.push(Edge::new(anchor_id, target_id, Relation::Attests, Provenance::ReceiptChain)?);
    }
    Ok(edges)
}

/// Derives the resolved head's `Receipts`/`Attests` edges: empty unless
/// BOTH (1) [`verify_local_chain_from_head`] confirms the head's own
/// `hash_self`, and every LOCAL predecessor's, actually verifies (H4
/// hardening), AND (2) [`verify_head_committed_at_head`] confirms the
/// head's own origin file is COMMITTED authority, not merely present on
/// disk (P0 hardening — see this module's own "P0 hardening" doc section).
/// Either refusal is loudly disclosed on stderr rather than silently
/// downgraded to look like an ordinary no-match (see [`ReceiptExtractor::
/// extract_gate`]'s own doc, and this module's own "Why the resolved
/// head's `Anchor` identity never changes" section for why disclosure
/// cannot instead take the form of a distinct anchor/error here).
///
/// # Errors
///
/// Returns [`UltramapError`] if [`Edge::new`] itself refuses a derived
/// edge, or if [`verify_head_committed_at_head`]'s own
/// [`crate::repo::RepoAt::read_blob_at_head`] call fails for a genuine git
/// I/O reason (never for "not tracked", which is a typed
/// [`CommitVerificationDefect`] instead) — neither is something this
/// function decides on its own.
#[allow(clippy::too_many_arguments)] // every parameter is a distinct, already-derived local this call site owns; bundling them into a struct would only relocate, not reduce, this function's real fan-in.
fn edges_for_verified_head(
    gate_name: &str,
    receipts: &[LatticeReceipt],
    origins: &[PathBuf],
    file_bytes: &BTreeMap<PathBuf, Vec<u8>>,
    head_index: usize,
    head: &LatticeReceipt,
    anchor_id: AnchorId,
    vocabulary: &CodeVocabulary,
    repo: &RepoAt,
    eligible: &[bool],
) -> Result<Vec<Edge>, UltramapError> {
    if let Err(defect) = verify_local_chain_from_head(receipts, origins, file_bytes, head_index, eligible) {
        eprintln!(
            "ReceiptExtractor::extract_gate: gate '{gate_name}' head '{}' failed H4 hash_self \
             verification ({defect:?}) -- refusing to mint any Attests/Receipts edge from its \
             evidence (an unauthenticated head can never attest). The gate's own \
             ReceiptChainHead anchor is still emitted unchanged (the frozen tests/\
             freshness_seed.rs oracle requires exactly one, identity-unchanged anchor per \
             uniquely-resolved gate regardless of hash-verification outcome); this stderr line \
             is this refusal's disclosure.",
            head.id.as_str()
        );
        return Ok(Vec::new());
    }

    let Some(head_origin) = origins.get(head_index) else {
        eprintln!(
            "ReceiptExtractor::extract_gate: gate '{gate_name}' head '{}' has no recorded origin \
             file at index {head_index} -- refusing to mint any Attests/Receipts edge from it \
             (should not occur in practice; a defensive, disclosed refusal rather than a panic).",
            head.id.as_str()
        );
        return Ok(Vec::new());
    };
    if let Err(defect) = verify_head_committed_at_head(repo, head_origin, file_bytes)? {
        eprintln!(
            "ReceiptExtractor::extract_gate: gate '{gate_name}' head '{}' (origin {}) failed P0 \
             committed-at-HEAD verification ({defect:?}) -- refusing to mint any Attests/Receipts \
             edge from its evidence. A self-consistent hash_self proves the file is internally \
             consistent, never that it was authorized: an actor who can write to the working \
             tree (but never commit) can compute a correct hash_self over their own forged \
             receipt just as easily as a legitimate tool computes a real one -- see this \
             module's own \"P0 hardening\" doc section. The gate's own ReceiptChainHead anchor \
             is still emitted unchanged; this stderr line is this refusal's disclosure.",
            head.id.as_str(),
            head_origin.display()
        );
        return Ok(Vec::new());
    }

    let corpus = attestation_corpus(head);
    let tokens = extract_identifier_tokens(&corpus);
    let mut edges = Vec::new();
    for target_id in resolve_identifier_edge_targets(&tokens, vocabulary) {
        edges.push(Edge::new(anchor_id, target_id, Relation::Receipts, Provenance::ReceiptChain)?);
        edges.push(Edge::new(anchor_id, target_id, Relation::Attests, Provenance::ReceiptChain)?);
    }
    Ok(edges)
}

impl SurfaceExtractor for ReceiptExtractor {
    fn surface(&self) -> Surface {
        Surface::Versioned(VersionedSurface::Receipt)
    }

    /// Reads exclusively through
    /// [`crate::extract::snapshot_source::WorkTreeSource`] (see this
    /// module's own "as-built amendment (P1 pattern step..." doc) —
    /// `receipts_root` (this type's own field doc) is documented
    /// repository-root-relative, and is now resolved via the same strict
    /// [`committed_receipts_root`] check [`ReceiptExtractor::extract_committed`]
    /// already used (a disclosed, fail-closed-only delta: an absolute
    /// `receipts_root` that does not resolve inside the pinned repository
    /// root is now refused rather than silently forwarded to the read
    /// primitive unresolved — see this module's own "as-built amendment"
    /// doc). Every production caller (`ll-cli`'s `root.join(...)`) always
    /// supplies an absolute, in-repo path, so this delta is unobservable in
    /// production.
    fn extract(&self, repo: &RepoAt) -> Result<Extraction, UltramapError> {
        let cap = repo.open_read_capability()?;
        let cap = &cap;
        let as_of = cap.head().clone();
        let root = committed_receipts_root(&self.receipts_root, repo.root())?;
        let by_gate = gather_receipt_documents(&self.receipts_root, repo.root(), &WorkTreeSource::new(cap))?;

        // Built ONCE per `extract()` call, never per-gate.
        let vocabulary = build_code_vocabulary(repo)?;

        let mut anchors = Vec::new();
        let mut edges = Vec::new();
        for (gate_name, documents) in by_gate {
            match Self::extract_gate(cap, &root, &gate_name, documents, &vocabulary, repo)? {
                GateOutcome::NoReceipts => {}
                GateOutcome::Resolved(anchor, gate_edges) => {
                    anchors.push(anchor);
                    edges.extend(gate_edges);
                }
                GateOutcome::ChainBroken(anchor) => {
                    anchors.push(anchor);
                }
            }
        }

        Ok(Extraction::new(anchors, edges, Vec::new(), as_of))
    }
}

// ============================================================================
// The lenient fallback wire type (this module's own; never `ll_core`).
// ============================================================================

/// This extractor's OWN fallback wire shape for a `fable.receipt.v1`
/// document — identical to [`ll_core::LatticeReceipt`]'s fields except
/// [`LenientReceiptWire::links`], which accepts EITHER the base schema's
/// own plain-string-array shape or the real, on-disk `{kind, value}`-
/// object-array shape. [`LenientReceiptWire::into_lattice_receipt`]
/// normalizes either shape into the same `Vec<String>`
/// [`LatticeReceipt::links`] already carries. `bay_id`/`loom_id`/
/// `seat_id`/`compacted` are `lattice.receipt.v1` EXTENSIONS this fallback
/// never claims — they default exactly as [`LatticeReceipt::new`] itself
/// defaults them for a fresh receipt.
#[derive(Debug, Clone, Deserialize)]
struct LenientReceiptWire {
    schema: String,
    id: ReceiptId,
    ts: String,
    actor: String,
    action: String,
    permission_class: PermissionClass,
    verdict: Verdict,
    evidence: Vec<Evidence>,
    #[serde(default)]
    links: Vec<LenientLink>,
    #[serde(default)]
    hash_prev: Option<String>,
    #[serde(default)]
    hash_self: Option<String>,
}

impl LenientReceiptWire {
    /// Converts this lenient wire shape into a real [`LatticeReceipt`].
    fn into_lattice_receipt(self) -> LatticeReceipt {
        LatticeReceipt {
            schema: self.schema,
            id: self.id,
            ts: self.ts,
            actor: self.actor,
            action: self.action,
            permission_class: self.permission_class,
            verdict: self.verdict,
            evidence: self.evidence,
            links: self.links.into_iter().map(LenientLink::normalize).collect(),
            hash_prev: self.hash_prev,
            hash_self: self.hash_self,
            bay_id: None,
            loom_id: None,
            seat_id: None,
            compacted: false,
        }
    }
}

/// One `links[]` entry's wire shape, accepting EITHER the base schema's
/// own plain string form OR the real, on-disk `{"kind": ..., "value":
/// ...}` object form. `#[serde(untagged)]` tries each variant in
/// declaration order; a plain JSON string never structurally matches the
/// object variant's required `kind`/`value` keys, and vice versa, so the
/// choice is unambiguous — never a guess.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum LenientLink {
    /// The base schema's own shape: a bare string reference.
    Plain(String),
    /// The real, on-disk shape 14/72 committed receipts actually use.
    KindValue {
        /// The link's kind label (e.g. `"design"`).
        kind: String,
        /// The link's target value (e.g. `"DESIGN_P4.md"`).
        value: String,
    },
}

impl LenientLink {
    /// Normalizes either wire shape into one `String`: a plain entry
    /// passes through verbatim; a `{kind, value}` entry becomes
    /// `"kind:value"` — a lossless, deterministic encoding that keeps
    /// [`LatticeReceipt::links`]'s own `Vec<String>` shape completely
    /// unchanged (never touching `ll_core`).
    fn normalize(self) -> String {
        match self {
            LenientLink::Plain(s) => s,
            LenientLink::KindValue { kind, value } => format!("{kind}:{value}"),
        }
    }
}

/// Raw committed-link representation used only by the immutable audit path.
/// Unlike [`LenientLink`], it retains object-vs-string provenance and unknown
/// object members so the reserved `supersedes` authority language cannot be
/// acquired through normalization or parser ambiguity.
#[derive(Debug, Clone, PartialEq, Eq)]
enum CommittedRawLink {
    Plain(String),
    KindValue {
        kind: String,
        value: String,
        extra_members: BTreeSet<String>,
    },
}

impl<'de> Deserialize<'de> for CommittedRawLink {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct RawLinkVisitor;

        impl<'de> serde::de::Visitor<'de> for RawLinkVisitor {
            type Value = CommittedRawLink;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a plain link string or an object with unique kind/value members")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(CommittedRawLink::Plain(value.to_string()))
            }

            fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(CommittedRawLink::Plain(value))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut kind: Option<String> = None;
                let mut value: Option<String> = None;
                let mut extra_members = BTreeSet::new();
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "kind" => {
                            if kind.is_some() {
                                return Err(serde::de::Error::duplicate_field("kind"));
                            }
                            kind = Some(map.next_value::<String>()?);
                        }
                        "value" => {
                            if value.is_some() {
                                return Err(serde::de::Error::duplicate_field("value"));
                            }
                            value = Some(map.next_value::<String>()?);
                        }
                        _ => {
                            if !extra_members.insert(key.clone()) {
                                return Err(serde::de::Error::custom(format!(
                                    "duplicate link member '{key}'"
                                )));
                            }
                            let _: serde::de::IgnoredAny = map.next_value()?;
                        }
                    }
                }
                let kind = kind.ok_or_else(|| serde::de::Error::missing_field("kind"))?;
                let value = value.ok_or_else(|| serde::de::Error::missing_field("value"))?;
                Ok(CommittedRawLink::KindValue {
                    kind,
                    value,
                    extra_members,
                })
            }
        }

        deserializer.deserialize_any(RawLinkVisitor)
    }
}

/// The committed path's minimal extension metadata. Receipt business fields
/// continue to be parsed by [`parse_receipt_file`]; this parallel recognizer
/// exists solely to preserve the declared gate and original link wire shape.
#[derive(Debug, Clone, Deserialize)]
struct CommittedReceiptMetadata {
    id: ReceiptId,
    #[serde(default)]
    gate: Option<String>,
    #[serde(default)]
    links: Vec<CommittedRawLink>,
}

// ============================================================================
// Hash-chain integrity pre-check (L2#2).
// ============================================================================

/// A defect this module's hash-chain OWNERSHIP/MULTIPLICITY pre-check
/// ([`check_chain_integrity`]) can find in a gate's aggregated receipt
/// set, run BEFORE topology resolution ([`resolve_chain_head`]) even
/// begins — see the module doc's own SHO-closure and
/// "Why an ownership/multiplicity check" sections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChainIntegrityDefect {
    /// Two receipts in the local set declare the identical, non-empty
    /// `id`.
    DuplicateId,
    /// Two receipts in the local set declare the identical, non-empty
    /// `hash_self`.
    DuplicateHash,
    /// A single local `hash_self` value is claimed as `hash_prev` by MORE
    /// THAN ONE local receipt — a predecessor with multiple successors (a
    /// genuine branch, or the forged-hash-collision attack this check
    /// exists to close).
    Branching,
}

impl ChainIntegrityDefect {
    /// The wire tag folded into [`chain_integrity_violation_normalized_name`].
    fn wire(self) -> &'static str {
        match self {
            ChainIntegrityDefect::DuplicateId => "duplicate-id",
            ChainIntegrityDefect::DuplicateHash => "duplicate-hash",
            ChainIntegrityDefect::Branching => "branching",
        }
    }
}

/// Verifies `receipts` (one gate directory's aggregated local set) is free
/// of a duplicate `id`, a duplicate `hash_self`, or a LOCAL predecessor
/// referenced as `hash_prev` by more than one receipt. Runs BEFORE
/// [`resolve_chain_head`]: a receipt whose `hash_prev` does not resolve to
/// any LOCAL `hash_self` is never considered here at all (an external —
/// possibly cross-gate, possibly genesis — predecessor is not this
/// function's concern; [`resolve_chain_head`]'s own candidate-count
/// topology check is what flags two such receipts as an ambiguous fork).
///
/// # Closing the forged-hash-collision attack
///
/// The finding's own attack: for a genuine fork `A`/`B` sharing an
/// external predecessor `P` (`A.hash_prev = B.hash_prev = P`, `P` absent
/// from the local set), a THIRD receipt `C` legitimately succeeds `A`
/// (`C.hash_prev = A.hash_self`) but its own `hash_self` is FORGED to the
/// literal string `P` — the SAME value `A`/`B`'s `hash_prev` already
/// uses. This function's `owner_of_hash` map (built from the LOCAL,
/// UNIQUE `hash_self` values only) now maps `P` to `C`; resolving `A`'s
/// and `B`'s `hash_prev = P` against that map means BOTH `A` and `B` are
/// locally attributed to `C` as their predecessor — `C` acquires TWO local
/// successors, exceeding the multiplicity-of-1 limit, and this function
/// returns [`ChainIntegrityDefect::Branching`] before topology resolution
/// ever runs. See this module's `check_chain_integrity_reproduces_the_
/// forged_hash_collision_attack` test for the executable proof.
fn check_chain_integrity(receipts: &[LatticeReceipt]) -> Result<(), ChainIntegrityDefect> {
    let mut seen_ids: BTreeSet<&str> = BTreeSet::new();
    let mut owner_of_hash: BTreeMap<&str, usize> = BTreeMap::new();
    for (index, receipt) in receipts.iter().enumerate() {
        if !seen_ids.insert(receipt.id.as_str()) {
            return Err(ChainIntegrityDefect::DuplicateId);
        }
        if let Some(hash_self) = receipt.hash_self.as_deref() {
            if owner_of_hash.insert(hash_self, index).is_some() {
                return Err(ChainIntegrityDefect::DuplicateHash);
            }
        }
    }

    let mut successor_count: BTreeMap<usize, usize> = BTreeMap::new();
    for receipt in receipts {
        let Some(hash_prev) = receipt.hash_prev.as_deref() else { continue };
        let Some(&owner_index) = owner_of_hash.get(hash_prev) else { continue };
        let count = successor_count.entry(owner_index).or_insert(0);
        *count += 1;
        if *count > 1 {
            return Err(ChainIntegrityDefect::Branching);
        }
    }
    Ok(())
}

/// The literal marker folded into an integrity-violation anchor's
/// [`Locator::normalized_name`] — see [`chain_integrity_violation_normalized_name`].
const CHAIN_INTEGRITY_MARKER: &str = "chain-integrity";

/// Builds the disclosed-finding [`Locator::normalized_name`] a
/// [`ChainIntegrityDefect`]-broken chain carries:
/// `"<gate>::chain-integrity::<reason>"` — never colliding with a healthy
/// head's plain `gate_name`, and never colliding with a topology-broken
/// chain's `"<gate>::chain-fork::<n>"` marker (a different literal
/// segment).
fn chain_integrity_violation_normalized_name(gate_name: &str, defect: ChainIntegrityDefect) -> String {
    format!("{gate_name}::{CHAIN_INTEGRITY_MARKER}::{}", defect.wire())
}

/// A deterministic, re-derivable fingerprint of an integrity-violation's
/// receipt set: the length-framed BLAKE3 hash of `defect`'s wire tag
/// followed by every local receipt's `id` (sorted, so extraction order
/// never affects the digest). Never the receipts' content (D-STORE).
fn chain_integrity_violation_content_digest(receipts: &[LatticeReceipt], defect: ChainIntegrityDefect) -> [u8; 32] {
    let mut ids: Vec<&[u8]> = receipts.iter().map(|r| r.id.as_str().as_bytes()).collect();
    ids.sort_unstable();
    let mut parts: Vec<&[u8]> = vec![defect.wire().as_bytes()];
    parts.extend(ids);
    blake3_len_framed(&parts)
}

/// Builds the dedicated, first-class broken-chain [`Anchor`] a gate whose
/// receipts fail [`check_chain_integrity`] reports. Never an attestation
/// source — the caller ([`ReceiptExtractor::extract_gate`]) attaches zero
/// edges to it. `derivation_path`/`content_digest` are scoped to the gate
/// directory (a coarse, documented choice — an integrity violation, by
/// definition, has no single well-defined "head file" to re-derive
/// against, and this anchor never attests anything, so a coarser
/// freshness re-derivation carries no attestation-forgery risk).
fn chain_integrity_violation_anchor(
    cap: &ReadCapability,
    gate_dir: &Path,
    gate_name: &str,
    receipts: &[LatticeReceipt],
    defect: ChainIntegrityDefect,
) -> Anchor {
    let module_path = gate_dir.display().to_string();
    let locator = Locator {
        surface: Surface::Versioned(VersionedSurface::Receipt),
        module_path: module_path.clone(),
        normalized_name: chain_integrity_violation_normalized_name(gate_name, defect),
        kind: AnchorKind::ReceiptChainHead {
            gate: gate_name.to_string(),
        },
    };
    let token = cap.derivation_token();
    Anchor::new(
        locator,
        Confidence::Exact,
        module_path.clone(),
        None,
        chain_integrity_violation_content_digest(receipts, defect),
        cap.head().clone(),
        Provenance::ReceiptChain,
        module_path,
        None,
        &token,
    )
}

// ============================================================================
// Attestation corpus + bounded identifier tokenization (L2#1/L4#3).
// ============================================================================

/// Builds the bounded attestation corpus for `head` (L2#1/L4#3): iff
/// `head.verdict` is [`Verdict::Pass`], the `value` string of at most
/// [`MAX_ATTESTATION_EVIDENCE_ENTRIES`] of its `evidence[]` entries, up to
/// a combined [`MAX_ATTESTATION_CORPUS_BYTES`] ceiling (an entry that
/// would exceed the remaining budget is skipped entirely, never
/// byte-truncated). A non-Pass head (`fail`/`partial`/`skipped`/
/// `blocked`) yields an empty corpus — structurally, never an attestation
/// source, regardless of what its evidence names (L2#1).
fn attestation_corpus(head: &LatticeReceipt) -> Vec<&str> {
    if head.verdict != Verdict::Pass {
        return Vec::new();
    }
    let mut corpus = Vec::new();
    let mut budget = MAX_ATTESTATION_CORPUS_BYTES;
    for evidence in head.evidence.iter().take(MAX_ATTESTATION_EVIDENCE_ENTRIES) {
        let len = evidence.value.len();
        if len > budget {
            continue;
        }
        corpus.push(evidence.value.as_str());
        budget -= len;
    }
    corpus
}

/// `true` iff `c` is a "word" character — alphanumeric or underscore, the
/// same class a `\w`/`\b` regex assertion uses.
fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// `true` iff `c` may appear inside an EXTENDED identifier token — a word
/// character, `:` (a qualified tail's `::`, the one punctuation character
/// a [`CodeVocabulary`] key can currently embed), or `-`. Hyphen-merging
/// currently matches no live `CodeVocabulary` key (no Rust identifier
/// contains one, and this module no longer indexes crate names — see
/// [`build_code_vocabulary`]'s own "as-built amendment" doc) but is kept
/// rather than removed: a hyphen-merged token still only ever narrows
/// [`extract_identifier_tokens`]'s own output (never widens it — the same
/// subset-safety property that function's own doc comment proves), so
/// retaining it costs nothing and keeps this tokenizer's behaviour stable
/// should a future phase reintroduce a hyphen-bearing vocabulary.
fn is_extended_token_char(c: char) -> bool {
    is_word_char(c) || c == '-' || c == ':'
}

/// Extracts a bounded set of candidate identifier tokens from `corpus`
/// (L4#3): each maximal run of [`is_extended_token_char`] characters,
/// trimmed of any leading/trailing NON-word character (so a token always
/// starts and ends with a word character — the same shape every
/// [`CodeVocabulary`] key has), inserted up to [`MAX_ATTESTATION_TOKENS`]
/// distinct tokens.
///
/// This is a coarser, SUBSET-SAFE approximation of
/// [`word_boundary_contains`]'s own substring-with-boundary-check
/// semantics: every token this function extracts also satisfies
/// [`word_boundary_contains`]'s boundary rule (its own boundary condition
/// — the char immediately outside the run must be outside the EXTENDED
/// class — implies `word_boundary_contains`'s looser "not a word char"
/// condition), so a `BTreeSet` intersection against this token set can
/// only ever find a SUBSET of the matches a full, unbounded
/// per-vocabulary-entry substring scan would find — never a new
/// false-positive class. This lets identifier matching cost O(|corpus|)
/// ONCE per gate rather than O(|vocabulary| × |corpus|) per vocabulary
/// entry.
fn extract_identifier_tokens(corpus: &[&str]) -> BTreeSet<String> {
    let mut tokens: BTreeSet<String> = BTreeSet::new();
    for text in corpus {
        let mut run_start: Option<usize> = None;
        for (index, ch) in text.char_indices() {
            if is_extended_token_char(ch) {
                if run_start.is_none() {
                    run_start = Some(index);
                }
            } else if let Some(start) = run_start.take() {
                if !push_bounded_token(text, start, index, &mut tokens) {
                    return tokens;
                }
            }
        }
        if let Some(start) = run_start {
            if !push_bounded_token(text, start, text.len(), &mut tokens) {
                return tokens;
            }
        }
    }
    tokens
}

/// Inserts the word-trimmed token `text[start..end]` into `tokens` (a
/// no-op if trimming leaves it empty), returning `false` once
/// [`MAX_ATTESTATION_TOKENS`] has been reached — the caller stops scanning
/// immediately (L4#3). `start`/`end` are always valid UTF-8 char
/// boundaries (drawn from [`str::char_indices`]/`text.len()`).
fn push_bounded_token(text: &str, start: usize, end: usize, tokens: &mut BTreeSet<String>) -> bool {
    let trimmed = text[start..end].trim_matches(|c: char| !is_word_char(c));
    if !trimmed.is_empty() {
        tokens.insert(trimmed.to_string());
    }
    tokens.len() < MAX_ATTESTATION_TOKENS
}

/// `true` iff `needle` occurs at least once in `haystack` as a WORD-
/// BOUNDARY-EXACT match: the character immediately before the match (if
/// any) and the character immediately after it (if any) are both NOT
/// "word" characters — the same semantics a `\bneedle\b` regex assertion
/// carries. Internal characters of `needle` are never boundary-checked.
/// No regex engine or dependency: [`str::match_indices`] (always char-
/// boundary-safe) plus two single-character classification checks per
/// candidate match. Used directly by this module's own unit tests to
/// characterize the matching semantics [`extract_identifier_tokens`]
/// approximates; production matching goes through the bounded token-set
/// path instead (L4#3).
#[cfg(test)]
fn word_boundary_contains(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    haystack.match_indices(needle).any(|(start, matched)| {
        let end = start + matched.len();
        let before_ok = haystack[..start].chars().next_back().is_none_or(|c| !is_word_char(c));
        let after_ok = haystack[end..].chars().next().is_none_or(|c| !is_word_char(c));
        before_ok && after_ok
    })
}

// ============================================================================
// CodeVocabulary + identifier-reference resolution.
// ============================================================================

/// The subset of a [`CodeExtractor`] pass this extractor cross-references
/// when deriving `Receipts`/`Attests` edges. Built ONCE per
/// [`ReceiptExtractor::extract`] call (never per-gate) so the cost of
/// walking/parsing the workspace's Rust source is paid at most once.
#[derive(Debug, Clone, Default)]
struct CodeVocabulary {
    /// `"<file-stem>::<bare-name>"` -> every code [`AnchorId`] that string
    /// identifies.
    by_qualified_tail: BTreeMap<String, Vec<AnchorId>>,
    /// The bare (final-segment) item name -> every code [`AnchorId`]
    /// sharing that name.
    by_bare_name: BTreeMap<String, Vec<AnchorId>>,
}

/// Runs a real [`CodeExtractor`] pass (rooted at `repo`'s own repository
/// root) over the repository and indexes its anchors into a
/// [`CodeVocabulary`]. A repository with no committed `Cargo.toml` has no
/// Code surface and therefore yields an empty vocabulary. Once a committed
/// manifest exists, every committed-Code extraction failure is propagated:
/// malformed or over-budget Code must never silently shrink authoritative
/// Receipt edges into an empty vocabulary.
///
/// # As-built amendment (real-repo dangling-audit closure,
/// # `state/ultramap/gate-ultramap-64-dangling-diagnosis.md`)
///
/// This vocabulary previously also indexed every distinct crate directory
/// name observed (`crate_names`), and [`resolve_identifier_edge_targets`]
/// resolved a bare crate-name token hit to a synthetic, deterministic
/// `Versioned(Code)` `Mod` [`Locator`] (`crate_level_locator`, since
/// removed) naming the crate as a whole. Run against the real habitat
/// checkout, [`ll_ultramap::audit::audit`] found this was the **entire**
/// explanation for every one of 64 real dangling `Receipts`/`Attests`
/// findings (`lattice ultramap audit --since <root> --list-dangling`,
/// zero exceptions) — because [`CodeExtractor`] structurally never anchors
/// a whole crate as a single coordinate (its anchor model is exhaustively
/// `fn`/`method`/`struct`/`enum`/`trait`/`mod`-DECLARATION/`impl`, one
/// [`Anchor`] per real `syn` item; "the crate as a whole" is not, and was
/// never designed to be, one of those), that synthetic target could
/// NEVER become a real anchor without a materially larger, out-of-P0-scope
/// change to `CodeExtractor` itself. Because
/// [`crate::audit::DanglingFinding::target_path`] is always `None` for a
/// target that never had a real path (see `audit.rs`'s own module doc),
/// [`crate::audit::classify_dangling_via_diff`]'s U-17 rule — fail-closed
/// on an unverifiable target — classified every one of these
/// unconditionally, permanently [`crate::audit::TombstoneClass::RedBreak`],
/// for the lifetime of the coordinate space: no future diff could ever
/// turn it green, because the target was never a real, path-addressable
/// thing whose deletion a diff could record. Continuing to mint this edge
/// therefore asked U-17 a question it can never answer, on every receipt
/// that merely mentions a crate name in its evidence prose — not a
/// temporarily-unclosed gap, a structurally permanent one. This module now
/// only ever mints a `Receipts`/`Attests` edge toward a real, already
/// federated code coordinate (`by_qualified_tail`/`by_bare_name`): a
/// legitimate attestation signal this narrowing does discard (a receipt
/// that verifies "the whole crate" by name alone can no longer express
/// that as a typed edge at P0), but a signal this crate has no anchor
/// kind capable of representing without extending [`CodeExtractor`]'s own
/// P0-scoped anchor model — a decision for that fiber, not a filter
/// applied after the fact to an audit finding (the auditor itself, and
/// its classification logic, are byte-for-byte unchanged by this
/// amendment).
fn build_code_vocabulary(repo: &RepoAt) -> Result<CodeVocabulary, UltramapError> {
    // A receipts-only repository legitimately has no Code surface. When a
    // manifest does exist, however, vocabulary authority comes exclusively
    // from the pinned commit. In particular, never inspect mutable/untracked
    // Rust and never collapse a genuine extraction error to an empty graph.
    if repo.read_blob_at_head("Cargo.toml")?.is_none() {
        return Ok(CodeVocabulary::default());
    }
    let extraction = CodeExtractor::new().extract_committed(repo)?;
    let mut vocabulary = CodeVocabulary::default();
    // SHO lens-3 round-7 HIGH: a code anchor may only become an Attests/Receipts
    // edge TARGET if its derivation region is COMMITTED at HEAD, byte-for-byte.
    // This is the symmetric analog of the receipt-side committed-at-HEAD rule
    // (R6): BOTH ends of an authoritative attestation edge must be committed, so
    // the derived map never records a committed receipt attesting to
    // WORKING-TREE-ONLY code — which would let an uncommitted `pub fn` become
    // authoritative edge evidence and still let `audit` report a green committed
    // snapshot. An uncommitted (or locally-modified) code item is simply absent
    // from the edge-target vocabulary, so no edge is minted to it (never a
    // dangling one). Per-derivation-path HEAD-blob cache keeps this one
    // `read_blob_at_head` per FILE, not per anchor.
    let mut blob_cache: BTreeMap<String, Option<Vec<u8>>> = BTreeMap::new();
    for anchor in extraction.anchors() {
        if !code_anchor_is_committed_at_head(anchor, repo, &mut blob_cache)? {
            continue;
        }
        let bare = bare_item_name(&anchor.locator().normalized_name);
        if bare.is_empty() {
            continue;
        }
        vocabulary.by_bare_name.entry(bare.to_string()).or_default().push(anchor.id());
        let stem = file_stem_of(&anchor.locator().module_path);
        if !stem.is_empty() {
            vocabulary.by_qualified_tail.entry(format!("{stem}::{bare}")).or_default().push(anchor.id());
        }
    }
    Ok(vocabulary)
}

/// Whether `anchor`'s derivation region is COMMITTED at HEAD byte-for-byte —
/// the authority gate a code anchor must pass to become an Attests/Receipts
/// edge TARGET (SHO lens-3 round-7). `blob_cache` memoizes the HEAD blob per
/// derivation path so a committed workspace pays one
/// [`crate::repo::RepoAt::read_blob_at_head`] per FILE, not per anchor.
///
/// Unlike the freshness `None` case for the never-committed Just surface,
/// here `None` (the file is not tracked at HEAD at all — a working-tree-only
/// file) means NOT committed authority and excludes the anchor: an uncommitted
/// `pub fn` must never receive a real attestation edge.
///
/// # Errors
///
/// Propagates [`UltramapError`] iff [`crate::repo::RepoAt::read_blob_at_head`]
/// fails for a genuine git I/O reason (never for "not tracked", which is
/// `Ok(None)` — a clean, fail-closed exclusion).
fn code_anchor_is_committed_at_head(
    anchor: &Anchor,
    repo: &RepoAt,
    blob_cache: &mut BTreeMap<String, Option<Vec<u8>>>,
) -> Result<bool, UltramapError> {
    let committed = match blob_cache.entry(anchor.derivation_path().to_string()) {
        std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
        std::collections::btree_map::Entry::Vacant(entry) => entry.insert(repo.read_blob_at_head(anchor.derivation_path())?),
    };
    match committed {
        None => Ok(false),
        Some(bytes) => Ok(&content_digest_of_region(bytes, anchor.derivation_span()) == anchor.content_digest()),
    }
}

/// The bare (final `::`-segment) identifier a code anchor's
/// `normalized_name` names — `"admit"` for both `"admit"` and
/// `"inner::admit"`.
fn bare_item_name(normalized_name: &str) -> &str {
    match normalized_name.rsplit_once("::") {
        Some((_, tail)) => tail,
        None => normalized_name,
    }
}

/// `module_path`'s file stem (`"crates/ll-memory/src/store.rs"` ->
/// `"store"`), or an empty string if `module_path` has none.
fn file_stem_of(module_path: &str) -> String {
    Path::new(module_path).file_stem().map(|stem| stem.to_string_lossy().into_owned()).unwrap_or_default()
}

/// Scans `tokens` (the bounded set [`extract_identifier_tokens`]
/// produced) against `vocabulary` and returns the deduplicated set of
/// target [`AnchorId`]s a gate's `Receipts`/`Attests` edges should point
/// at. Each lookup is `O(log(vocabulary))` (a `BTreeMap` membership
/// check), never a substring scan (L4#3). Iteration order over
/// `tokens`/`vocabulary`'s `BTreeMap` fields, and the returned
/// `BTreeSet`, keep this function's output fully deterministic.
///
/// Every target this function returns names a REAL code coordinate
/// [`CodeExtractor`] already anchored in `vocabulary` — never a synthetic
/// coordinate this crate cannot federate (see [`build_code_vocabulary`]'s
/// own "as-built amendment" doc for the real-repo dangling-edge finding
/// this narrowing closes).
fn resolve_identifier_edge_targets(tokens: &BTreeSet<String>, vocabulary: &CodeVocabulary) -> BTreeSet<AnchorId> {
    let mut targets = BTreeSet::new();
    for token in tokens {
        if let Some(ids) = vocabulary.by_qualified_tail.get(token) {
            targets.extend(ids.iter().copied());
        }
        if let Some(ids) = vocabulary.by_bare_name.get(token) {
            targets.extend(ids.iter().copied());
        }
    }
    targets
}

// ============================================================================
// Free helper functions.
// ============================================================================

/// `true` iff `name`'s UTF-8 form ends in `.json`. A non-UTF8 name (or one
/// with a different extension) is simply not a receipt leaf this extractor
/// reads.
fn is_json_file(name: &OsStr) -> bool {
    Path::new(name).extension().is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
}

/// A light, pre-parse structural check: `true` iff `text` parses as JSON
/// and — whether a single object or an array of objects — every element
/// carries a `"schema"` key (of any value; the value itself is validated
/// later by [`is_accepted_schema`] inside [`parse_receipt_file`]). A file
/// failing this check is not treated as a receipt at all. Deliberately
/// narrower than a schema-VALUE check: a document carrying a `"schema"`
/// key naming an unrecognized value still reaches [`parse_receipt_file`]
/// and is still hard-refused there.
fn looks_like_a_receipt_document(text: &str) -> bool {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(text) else {
        return false;
    };
    let elements: Vec<&serde_json::Value> = match &value {
        serde_json::Value::Array(items) => items.iter().collect(),
        other => vec![other],
    };
    !elements.is_empty() && elements.iter().all(|element| element.get("schema").is_some())
}

/// Parses one receipt file's text, trying each accepted shape in order:
/// (1) a full `lattice.receipt.v1` chain array
/// ([`ll_core::parse_chain_json`]), (2) a single `lattice.receipt.v1`
/// object ([`ll_core::LatticeReceipt::from_json`]), then, per this
/// module's "Schema acceptance" doc section, (3) a `fable.receipt.v1`
/// chain array and (4) a single `fable.receipt.v1` object, BOTH parsed
/// through this module's own [`LenientReceiptWire`], accepted iff their
/// `schema` field is one of [`is_accepted_schema`]'s two constants. All
/// four failing is reported as one combined, honest reason.
fn parse_receipt_file(text: &str) -> Result<Vec<LatticeReceipt>, String> {
    let chain_err = match ll_core::parse_chain_json(text) {
        Ok(chain) => return Ok(chain),
        Err(err) => err,
    };
    let single_err = match LatticeReceipt::from_json(text) {
        Ok(single) => return Ok(vec![single]),
        Err(err) => err,
    };

    if let Ok(array) = serde_json::from_str::<Vec<LenientReceiptWire>>(text) {
        if !array.is_empty() {
            let receipts: Vec<LatticeReceipt> = array.into_iter().map(LenientReceiptWire::into_lattice_receipt).collect();
            if receipts.iter().all(|receipt| is_accepted_schema(&receipt.schema)) {
                return Ok(receipts);
            }
        }
    }
    if let Ok(single) = serde_json::from_str::<LenientReceiptWire>(text) {
        let receipt = single.into_lattice_receipt();
        if is_accepted_schema(&receipt.schema) {
            return Ok(vec![receipt]);
        }
    }

    Err(format!(
        "not a valid lattice.receipt.v1 receipt-chain array ({chain_err}) nor a single \
         lattice.receipt.v1 receipt ({single_err}), and does not parse as a well-formed \
         {FABLE_RECEIPT_SCHEMA} document (schema must be '{}' or '{FABLE_RECEIPT_SCHEMA}') either",
        ll_core::LATTICE_RECEIPT_SCHEMA
    ))
}

/// Parses one committed receipt document twice with intentionally separate
/// responsibilities: [`parse_receipt_file`] remains the receipt-schema
/// recognizer, while [`CommittedReceiptMetadata`] retains only the raw link
/// shape and declared gate needed by the committed supersession policy.
fn parse_committed_receipt_file(
    text: &str,
) -> Result<Vec<(LatticeReceipt, CommittedReceiptMetadata)>, String> {
    let receipts = parse_receipt_file(text)?;
    let metadata = if text.trim_start().starts_with('[') {
        serde_json::from_str::<Vec<CommittedReceiptMetadata>>(text)
            .map_err(|err| format!("committed receipt metadata is malformed: {err}"))?
    } else {
        vec![serde_json::from_str::<CommittedReceiptMetadata>(text)
            .map_err(|err| format!("committed receipt metadata is malformed: {err}"))?]
    };
    if receipts.len() != metadata.len() {
        return Err("committed receipt parser/metadata cardinality mismatch".to_string());
    }
    let mut paired = Vec::with_capacity(receipts.len());
    for (receipt, metadata) in receipts.into_iter().zip(metadata) {
        if receipt.id != metadata.id {
            return Err("committed receipt parser/metadata identity mismatch".to_string());
        }
        paired.push((receipt, metadata));
    }
    Ok(paired)
}

/// `true` iff `schema` is one of the two schema constants this extractor
/// accepts: [`ll_core::LATTICE_RECEIPT_SCHEMA`] or [`FABLE_RECEIPT_SCHEMA`].
///
/// The fallback path checks only the schema string, not
/// [`ll_core::LatticeReceipt::validate`]'s other field rules (blank
/// `ts`/`actor`/`action`/evidence `kind`/`value`) — those are
/// `lattice.receipt.v1`-SPECIFIC business rules layered on top of the
/// vendored BASE contract, not requirements of `fable.receipt.v1` itself:
/// a real committed receipt (`gates/receipts/gate-ll-0/
/// GATE-LL-0-0001-pass.json`) carries a deliberate, meaningful `{"kind":
/// "diff", "value": ""}` evidence entry, valid under the base schema's own
/// `type: "string"` requirement.
fn is_accepted_schema(schema: &str) -> bool {
    schema == FABLE_RECEIPT_SCHEMA || schema == ll_core::LATTICE_RECEIPT_SCHEMA
}

/// The result of attempting to resolve a gate directory's receipt set to
/// its one, unique chain head ("never a silently, arbitrarily picked
/// head" law). Pure topology only — this function never checks a
/// receipt's hash validity or ownership consistency; see
/// [`check_chain_integrity`] for that layer, which
/// [`ReceiptExtractor::extract_gate`] always runs FIRST.
#[derive(Debug)]
enum HeadResolution<'a> {
    /// Exactly one receipt has no successor — the chain's unambiguous tip.
    Unique(&'a LatticeReceipt),
    /// Zero receipts have no successor (a cycle: every receipt IS some
    /// other receipt's successor) or two-or-more independently do (a
    /// genuine fork/divergence) — both are a **broken chain**; `candidates`
    /// holds every receipt with no successor (empty for a cycle, `>= 2` for
    /// a fork), never a silently, arbitrarily chosen one of them.
    Broken { candidates: Vec<&'a LatticeReceipt> },
}

/// Classifies `receipts`' chain-head candidates: every receipt whose
/// `hash_self` is not referenced by any other receipt's `hash_prev` in the
/// same set (an unsealed receipt, `hash_self == None`, trivially counts).
/// [`find_chain_head`] is this function's thin, `Option`-returning
/// convenience wrapper for the common single-head case.
fn resolve_chain_head(receipts: &[LatticeReceipt]) -> HeadResolution<'_> {
    resolve_chain_head_excluding(receipts, &BTreeSet::new())
}

/// Applies an already-validated committed supersession overlay to head
/// candidacy only. Suppressed receipts remain in `receipts`, so predecessor
/// ownership and hash-chain verification still see the complete corpus.
fn resolve_chain_head_excluding<'a>(
    receipts: &'a [LatticeReceipt],
    suppressed: &BTreeSet<usize>,
) -> HeadResolution<'a> {
    let referenced_as_prev: BTreeSet<&str> = receipts.iter().filter_map(|r| r.hash_prev.as_deref()).collect();
    let candidates: Vec<&LatticeReceipt> = receipts
        .iter()
        .enumerate()
        .filter(|(index, _)| !suppressed.contains(index))
        .filter_map(|(_, receipt)| match receipt.hash_self.as_deref() {
            Some(hash) if referenced_as_prev.contains(hash) => None,
            _ => Some(receipt),
        })
        .collect();
    match candidates.len() {
        1 => HeadResolution::Unique(candidates[0]),
        _ => HeadResolution::Broken { candidates },
    }
}

/// A strict receipt identifier decomposed into its gate and four-digit serial.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CommittedReceiptKey {
    gate: String,
    id: String,
}

/// Stable fail-closed defects for the committed supersession authority
/// language. The wire tags are intentionally independent of attacker input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CommittedSupersessionDefect {
    PlainReservedLink,
    WrongCaseReservedKind,
    ReservedLinkExtraMember,
    DuplicateDeclaration,
    MalformedSourceId,
    MalformedTarget,
    MissingDeclaredGate,
    DirectoryGateMismatch,
    CrossGate,
    MissingTarget,
    SelfSupersession,
    MultipleSuperseders,
    SupersessionCycle,
    SupersederSuppressed,
    SupersederNotHead,
    SupersederHashInvalid,
    TargetHashInvalid,
}

impl CommittedSupersessionDefect {
    fn wire(self) -> &'static str {
        match self {
            Self::PlainReservedLink => "plain-reserved-link",
            Self::WrongCaseReservedKind => "wrong-case-reserved-kind",
            Self::ReservedLinkExtraMember => "reserved-link-extra-member",
            Self::DuplicateDeclaration => "duplicate-declaration",
            Self::MalformedSourceId => "malformed-source-id",
            Self::MalformedTarget => "malformed-target",
            Self::MissingDeclaredGate => "missing-declared-gate",
            Self::DirectoryGateMismatch => "directory-gate-mismatch",
            Self::CrossGate => "cross-gate",
            Self::MissingTarget => "missing-target",
            Self::SelfSupersession => "self-supersession",
            Self::MultipleSuperseders => "multiple-superseders",
            Self::SupersessionCycle => "cycle",
            Self::SupersederSuppressed => "suppressed-superseder",
            Self::SupersederNotHead => "superseder-not-head",
            Self::SupersederHashInvalid => "superseder-hash-invalid",
            Self::TargetHashInvalid => "target-hash-invalid",
        }
    }
}

fn parse_committed_gate_id(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("GATE-") else { return false };
    !rest.is_empty()
        && rest
            .split('-')
            .all(|component| !component.is_empty() && component.chars().all(|ch| ch.is_ascii_uppercase() || ch.is_ascii_digit()))
}

fn parse_committed_receipt_key(value: &str) -> Option<CommittedReceiptKey> {
    if value.len() > 128 || !value.is_ascii() {
        return None;
    }
    let (gate, serial) = value.rsplit_once('-')?;
    if serial.len() != 4 || !serial.bytes().all(|byte| byte.is_ascii_digit()) || !parse_committed_gate_id(gate) {
        return None;
    }
    Some(CommittedReceiptKey {
        gate: gate.to_string(),
        id: value.to_string(),
    })
}

fn validate_supersession_annotation(annotation: &str) -> bool {
    if !annotation.starts_with('(') || !annotation.ends_with(')') {
        return false;
    }
    let body = &annotation[1..annotation.len().saturating_sub(1)];
    if body.is_empty() || body.starts_with(' ') || body.ends_with(' ') {
        return false;
    }
    let mut depth = 0_usize;
    let mut scalars = 0_usize;
    let total = annotation.chars().count();
    for (position, ch) in annotation.chars().enumerate() {
        scalars = scalars.saturating_add(1);
        if scalars > 4096 || ch.is_control() {
            return false;
        }
        match ch {
            '(' => {
                depth = depth.saturating_add(1);
                if depth > 16 {
                    return false;
                }
            }
            ')' => {
                if depth == 0 {
                    return false;
                }
                depth -= 1;
                if depth == 0 && position + 1 != total {
                    return false;
                }
            }
            _ => {}
        }
    }
    depth == 0
}

fn parse_supersedes_value(value: &str) -> Option<CommittedReceiptKey> {
    if value.trim() != value {
        return None;
    }
    let (id, annotation) = match value.split_once(' ') {
        Some((id, annotation)) => (id, Some(annotation)),
        None => (value, None),
    };
    if annotation.is_some_and(|text| !validate_supersession_annotation(text)) {
        return None;
    }
    parse_committed_receipt_key(id)
}

fn is_plain_supersedes_claim(value: &str) -> bool {
    let keyword = value.split_once(':').map_or(value, |(prefix, _)| prefix);
    keyword.eq_ignore_ascii_case("supersedes")
}

fn receipt_head_candidate_indexes(receipts: &[LatticeReceipt]) -> BTreeSet<usize> {
    let referenced_as_prev: BTreeSet<&str> = receipts.iter().filter_map(|receipt| receipt.hash_prev.as_deref()).collect();
    receipts
        .iter()
        .enumerate()
        .filter_map(|(index, receipt)| match receipt.hash_self.as_deref() {
            Some(hash) if referenced_as_prev.contains(hash) => None,
            _ => Some(index),
        })
        .collect()
}

fn supersession_graph_has_cycle(edges: &BTreeMap<usize, usize>) -> bool {
    for &start in edges.keys() {
        let mut path = BTreeSet::new();
        let mut current = start;
        while let Some(&next) = edges.get(&current) {
            if !path.insert(current) {
                return true;
            }
            current = next;
        }
    }
    false
}

fn verify_supersession_participant(
    receipts: &[LatticeReceipt],
    origins: &[PathBuf],
    file_bytes: &BTreeMap<PathBuf, Vec<u8>>,
    origin_counts: &BTreeMap<&Path, usize>,
    index: usize,
) -> Result<(), HashVerificationDefect> {
    let receipt = receipts.get(index).ok_or(HashVerificationDefect::OriginBytesUnavailable)?;
    let origin = origins.get(index).ok_or(HashVerificationDefect::OriginBytesUnavailable)?;
    let sole_contributor = origin_counts.get(origin.as_path()).copied() == Some(1);
    verify_authority_receipt_hash_self(receipt, origin, file_bytes, sole_contributor)
}

fn collect_committed_supersession_declarations(
    metadata: &[CommittedReceiptMetadata],
) -> Result<Vec<(usize, CommittedReceiptKey)>, CommittedSupersessionDefect> {
    let mut declarations = Vec::new();
    for (source_index, record) in metadata.iter().enumerate() {
        let mut target: Option<CommittedReceiptKey> = None;
        for link in &record.links {
            match link {
                CommittedRawLink::Plain(value) if is_plain_supersedes_claim(value) => {
                    return Err(CommittedSupersessionDefect::PlainReservedLink);
                }
                CommittedRawLink::KindValue {
                    kind,
                    value,
                    extra_members,
                } if kind.eq_ignore_ascii_case("supersedes") => {
                    if kind != "supersedes" {
                        return Err(CommittedSupersessionDefect::WrongCaseReservedKind);
                    }
                    if !extra_members.is_empty() {
                        return Err(CommittedSupersessionDefect::ReservedLinkExtraMember);
                    }
                    if target.is_some() {
                        return Err(CommittedSupersessionDefect::DuplicateDeclaration);
                    }
                    target = Some(parse_supersedes_value(value).ok_or(
                        CommittedSupersessionDefect::MalformedTarget,
                    )?);
                }
                CommittedRawLink::Plain(_) | CommittedRawLink::KindValue { .. } => {}
            }
        }
        if let Some(target) = target {
            declarations.push((source_index, target));
        }
    }
    Ok(declarations)
}

/// Validates the operator-ratified policy-A authority language and returns
/// only the exact receipt indexes excluded from committed head candidacy.
/// No receipt is removed from integrity, predecessor, or hash verification.
fn reconcile_committed_supersessions(
    gate_name: &str,
    receipts: &[LatticeReceipt],
    metadata: &[CommittedReceiptMetadata],
    origins: &[PathBuf],
    file_bytes: &BTreeMap<PathBuf, Vec<u8>>,
) -> Result<BTreeSet<usize>, CommittedSupersessionDefect> {
    if receipts.len() != metadata.len() || receipts.len() != origins.len() {
        return Err(CommittedSupersessionDefect::MalformedTarget);
    }
    let mut id_index = BTreeMap::new();
    for (index, receipt) in receipts.iter().enumerate() {
        id_index.insert(receipt.id.as_str(), index);
    }
    let original_heads = receipt_head_candidate_indexes(receipts);
    let mut origin_counts: BTreeMap<&Path, usize> = BTreeMap::new();
    for origin in origins {
        *origin_counts.entry(origin.as_path()).or_insert(0) += 1;
    }

    let declarations = collect_committed_supersession_declarations(metadata)?;
    let all_committed = vec![true; receipts.len()];
    let mut edges = BTreeMap::new();
    let mut claimed_targets = BTreeMap::new();
    for (source_index, target_key) in declarations {
        if !original_heads.contains(&source_index) {
            return Err(CommittedSupersessionDefect::SupersederNotHead);
        }
        let source = receipts.get(source_index).ok_or(CommittedSupersessionDefect::MalformedSourceId)?;
        let source_key = parse_committed_receipt_key(source.id.as_str())
            .ok_or(CommittedSupersessionDefect::MalformedSourceId)?;
        let source_gate = metadata
            .get(source_index)
            .and_then(|record| record.gate.as_deref())
            .ok_or(CommittedSupersessionDefect::MissingDeclaredGate)?;
        if gate_name != source_gate.to_ascii_lowercase() || source_key.gate != source_gate {
            return Err(CommittedSupersessionDefect::DirectoryGateMismatch);
        }
        if target_key.gate != source_gate {
            return Err(CommittedSupersessionDefect::CrossGate);
        }
        let target_index = id_index
            .get(target_key.id.as_str())
            .copied()
            .ok_or(CommittedSupersessionDefect::MissingTarget)?;
        if target_index == source_index {
            return Err(CommittedSupersessionDefect::SelfSupersession);
        }
        let target_gate = metadata
            .get(target_index)
            .and_then(|record| record.gate.as_deref())
            .ok_or(CommittedSupersessionDefect::MissingDeclaredGate)?;
        let actual_target_key = parse_committed_receipt_key(receipts[target_index].id.as_str())
            .ok_or(CommittedSupersessionDefect::MalformedTarget)?;
        if target_gate != source_gate || actual_target_key.gate != source_gate {
            return Err(CommittedSupersessionDefect::CrossGate);
        }
        verify_supersession_participant(
            receipts,
            origins,
            file_bytes,
            &origin_counts,
            source_index,
        )
        .map_err(|_| CommittedSupersessionDefect::SupersederHashInvalid)?;
        verify_local_chain_from_head(receipts, origins, file_bytes, target_index, &all_committed)
            .map_err(|_| CommittedSupersessionDefect::TargetHashInvalid)?;
        if claimed_targets.insert(target_index, source_index).is_some() {
            return Err(CommittedSupersessionDefect::MultipleSuperseders);
        }
        edges.insert(source_index, target_index);
    }
    if supersession_graph_has_cycle(&edges) {
        return Err(CommittedSupersessionDefect::SupersessionCycle);
    }
    if edges.keys().any(|source| claimed_targets.contains_key(source)) {
        return Err(CommittedSupersessionDefect::SupersederSuppressed);
    }
    Ok(claimed_targets.into_keys().collect())
}

/// Computes, per receipt (by its parallel `origins` entry), whether that
/// receipt is committed at HEAD byte-for-byte — the committed-at-HEAD
/// eligibility that BOTH the chain-integrity subset (L4 round-5 suppression
/// fix in `extract_gate`) and [`resolve_chain_head_committed_first`] are
/// derived from. Single-sourcing it here is what guarantees the two can never
/// disagree about which receipts count as evidence: a receipt that integrity
/// ignores as uncommitted is the exact same receipt selection drops from
/// candidacy, and vice versa.
///
/// `origins[i]` is the on-disk origin of `receipts[i]` (pushed in lockstep by
/// the caller), so `origins.len()` is the receipt count.
///
/// # Errors
///
/// Propagates [`UltramapError`] iff a per-origin
/// [`verify_head_committed_at_head`] call fails for a genuine git I/O reason
/// (never for "not tracked at HEAD", which resolves to `eligible = false`).
fn committed_eligibility(
    origins: &[PathBuf],
    file_bytes: &BTreeMap<PathBuf, Vec<u8>>,
    repo: &RepoAt,
) -> Result<Vec<bool>, UltramapError> {
    let mut eligible: Vec<bool> = Vec::with_capacity(origins.len());
    for origin in origins {
        eligible.push(verify_head_committed_at_head(repo, origin, file_bytes)?.is_ok());
    }
    Ok(eligible)
}

/// The subset of `receipts` chain-integrity must run over so an uncommitted
/// receipt can never trip `ChainBroken` and SUPPRESS a gate's real, committed
/// attestations (SHO lens-3 round-5 HIGH). The rule mirrors
/// [`resolve_chain_head_committed_first`] EXACTLY, from the same `eligible`
/// vector [`committed_eligibility`] produces: if ANY receipt is committed at
/// HEAD, integrity (like selection) sees the committed-only subset; if NONE is
/// (the ordinary all-uncommitted local case), both see the whole set. Because
/// integrity and selection are computed over the identical subset, they can
/// never disagree about which receipts count as evidence — an uncommitted
/// collision is neither minted NOR allowed to suppress.
fn committed_subset_for_integrity(receipts: &[LatticeReceipt], eligible: &[bool]) -> Vec<LatticeReceipt> {
    if eligible.iter().any(|&is_eligible| is_eligible) {
        receipts
            .iter()
            .zip(eligible.iter())
            .filter(|(_, &is_eligible)| is_eligible)
            .map(|(receipt, _)| receipt.clone())
            .collect()
    } else {
        receipts.to_vec()
    }
}

/// Extends [`resolve_chain_head`]'s pure topology resolution with the P0b
/// hardening pass's committed-at-HEAD eligibility FILTER (see this module's
/// own "P0b hardening" doc section) — the head-selection call
/// [`ReceiptExtractor::extract_gate`] actually uses, in place of a bare
/// [`resolve_chain_head`] call.
///
/// `eligible[i]` is `receipts[i]`'s committed-at-HEAD eligibility, the one
/// [`committed_eligibility`] vector [`ReceiptExtractor::extract_gate`]
/// already computed for the chain-integrity subset — passed in rather than
/// recomputed here, so selection and integrity provably read the identical
/// vector (and the per-receipt git object-store reads behind it are paid
/// once per gate, never twice). `origins[i]` is `receipts[i]`'s on-disk
/// origin, used only to name a dropped candidate in its disclosure line.
/// Two outcomes:
///
/// - **No receipt in this gate is eligible at all:** falls back to plain,
///   unfiltered [`resolve_chain_head`] over the WHOLE set, UNCHANGED from
///   this module's pre-P0b behavior. There is no genuinely-committed
///   candidate to prefer over any other in this case, and downstream
///   committed-at-HEAD gating already, correctly, refuses to mint any edge
///   from whichever nominal head this resolves to either way — this
///   fallback exists purely to preserve this module's own frozen
///   "an uncommitted head's `Anchor` identity is byte-identical to a
///   committed twin's" invariant for that ordinary case (see this module's
///   own "Why the resolved head's `Anchor` identity never changes" doc
///   section).
/// - **At least one receipt IS eligible:** re-derives BOTH the tip-candidate
///   pool AND the `hash_prev`-based exclusion rule
///   [`resolve_chain_head`]'s own doc describes, restricted EXCLUSIVELY to
///   eligible receipts. An ineligible receipt can therefore never win
///   selection outright, and — the regression this pass actually closes —
///   an ineligible receipt's OWN `hash_prev` can never again exclude a
///   genuinely eligible receipt from candidacy by merely naming its
///   `hash_self`. Before this eligible-only recomputation runs, every
///   ineligible receipt that WOULD have contended for the plain, unfiltered
///   topology tip (never a routine local predecessor, which stays silent —
///   see `p0_local_predecessor_being_uncommitted_never_blocks_a_committed_
///   heads_attestation`) is loudly disclosed via `eprintln!`, exactly like
///   every other refusal this module already discloses non-silently.
///
/// [`check_chain_integrity`]'s own duplicate-id/duplicate-hash/branching
/// ownership check is unaffected — [`ReceiptExtractor::extract_gate`] still
/// runs it, over the full receipt set, BEFORE this function is ever called.
fn resolve_chain_head_committed_first<'a>(
    receipts: &'a [LatticeReceipt],
    origins: &[PathBuf],
    eligible: &[bool],
    gate_name: &str,
) -> HeadResolution<'a> {
    if !eligible.iter().any(|&is_eligible| is_eligible) {
        // Nothing local to this gate is committed at all yet -- see this
        // function's own doc for why the correct, invariant-preserving
        // behavior here is the plain, unfiltered fallback rather than an
        // empty (zero-candidate) result.
        return resolve_chain_head(receipts);
    }

    // Disclosure: every INELIGIBLE receipt the plain, unfiltered topology
    // rule would have let CONTEND for head-candidacy (i.e. that no OTHER
    // local receipt's `hash_prev` names as a predecessor) is loudly
    // disclosed here, BEFORE the eligible-only recomputation below silently
    // excludes it from candidacy without a trace. A receipt that is merely
    // an ordinary, already-excluded local predecessor (referenced as SOME
    // other receipt's `hash_prev`, eligible or not) never reaches this
    // branch — it was never a candidate to begin with, so dropping it is
    // not a P0b-relevant event.
    let referenced_as_prev_unfiltered: BTreeSet<&str> = receipts.iter().filter_map(|r| r.hash_prev.as_deref()).collect();
    for (index, receipt) in receipts.iter().enumerate() {
        if eligible[index] {
            continue;
        }
        let would_have_contended = match receipt.hash_self.as_deref() {
            Some(hash) => !referenced_as_prev_unfiltered.contains(hash),
            None => true,
        };
        if would_have_contended {
            eprintln!(
                "ReceiptExtractor::extract_gate: gate '{gate_name}' candidate '{}' (origin {}) is \
                 not committed at HEAD -- dropped from head-CANDIDACY before selection runs (P0b \
                 hardening), rather than only gated afterward, so it can never demote a genuinely \
                 committed receipt out of candidacy by naming it as its own hash_prev predecessor \
                 (this pass's own closed regression) -- see this module's own \"P0b hardening\" doc \
                 section. This stderr line is that drop's disclosure.",
                receipt.id.as_str(),
                origins[index].display()
            );
        }
    }

    // Eligible-only recomputation: mirrors `resolve_chain_head`'s own
    // topology rule exactly, with both the candidate pool and the
    // `referenced_as_prev` exclusion source restricted to eligible indices
    // only.
    let referenced_as_prev: BTreeSet<&str> = receipts
        .iter()
        .enumerate()
        .filter(|(index, _)| eligible[*index])
        .filter_map(|(_, receipt)| receipt.hash_prev.as_deref())
        .collect();
    let candidates: Vec<&LatticeReceipt> = receipts
        .iter()
        .enumerate()
        .filter(|(index, _)| eligible[*index])
        .filter(|(_, receipt)| match receipt.hash_self.as_deref() {
            Some(hash) => !referenced_as_prev.contains(hash),
            None => true,
        })
        .map(|(_, receipt)| receipt)
        .collect();

    match candidates.len() {
        1 => HeadResolution::Unique(candidates[0]),
        _ => HeadResolution::Broken { candidates },
    }
}

/// Locates the one receipt in `receipts` whose `hash_self` is not
/// referenced by any other receipt's `hash_prev` — the chain's current tip.
/// Returns `None` for [`HeadResolution::Broken`] (zero or more-than-one
/// candidate) — never an arbitrarily chosen one. A thin convenience
/// wrapper over [`resolve_chain_head`], kept `#[cfg(test)]`-only.
#[cfg(test)]
fn find_chain_head(receipts: &[LatticeReceipt]) -> Option<&LatticeReceipt> {
    match resolve_chain_head(receipts) {
        HeadResolution::Unique(head) => Some(head),
        HeadResolution::Broken { .. } => None,
    }
}

/// The literal marker folded into a topology-broken chain's
/// [`Locator::normalized_name`] by [`chain_fork_normalized_name`]. Chosen
/// so it can never collide with a real gate name: every real
/// `gates/receipts/*` directory name in this repository is drawn from the
/// `gate-*` naming convention, none of which embed a `"::"`-delimited
/// `chain-fork` segment.
const CHAIN_FORK_MARKER: &str = "chain-fork";

/// Builds the disclosed-finding [`Locator::normalized_name`] a
/// topology-broken chain's [`chain_fork_anchor`] carries: `"<gate>::
/// chain-fork::<candidate-count>"` — `candidate_count` is `0` for a cycle
/// or `>= 2` for a fork, a real, derived fact, never a fabricated one.
fn chain_fork_normalized_name(gate_name: &str, candidate_count: usize) -> String {
    format!("{gate_name}::{CHAIN_FORK_MARKER}::{candidate_count}")
}

/// A deterministic, re-derivable fingerprint of a broken chain's candidate
/// set: the length-framed BLAKE3 hash of every candidate's `hash_self`
/// (sorted, so extraction order never affects it), an unsealed
/// candidate's missing `hash_self` framed as an empty string. Never the
/// candidates' content — only ordering/identity evidence (D-STORE).
fn chain_fork_content_digest(candidates: &[&LatticeReceipt]) -> [u8; 32] {
    let mut hashes: Vec<&[u8]> = candidates.iter().map(|r| r.hash_self.as_deref().unwrap_or("").as_bytes()).collect();
    hashes.sort_unstable();
    blake3_len_framed(&hashes)
}

/// Builds the dedicated, first-class broken-chain [`Anchor`] a gate whose
/// receipts do not resolve to a UNIQUE chain head reports (fork or cycle).
/// Never an attestation source — the caller attaches zero edges to it.
/// `derivation_path`/`content_digest` are scoped to the gate directory
/// (same documented scope decision as
/// [`chain_integrity_violation_anchor`] — no single well-defined "head
/// file" exists for a genuinely ambiguous chain, and this anchor never
/// attests anything).
fn chain_fork_anchor(cap: &ReadCapability, gate_dir: &Path, gate_name: &str, candidates: &[&LatticeReceipt]) -> Anchor {
    let module_path = gate_dir.display().to_string();
    let locator = Locator {
        surface: Surface::Versioned(VersionedSurface::Receipt),
        module_path: module_path.clone(),
        normalized_name: chain_fork_normalized_name(gate_name, candidates.len()),
        kind: AnchorKind::ReceiptChainHead {
            gate: gate_name.to_string(),
        },
    };
    let token = cap.derivation_token();
    Anchor::new(
        locator,
        Confidence::Exact,
        module_path.clone(),
        None,
        chain_fork_content_digest(candidates),
        cap.head().clone(),
        Provenance::ReceiptChain,
        module_path,
        None,
        &token,
    )
}

// ============================================================================
// H4 hardening: hash_self verification (see this module's own "H4
// hardening" doc section).
// ============================================================================

/// One way [`verify_receipt_hash_self`]/[`verify_local_chain_from_head`]
/// can find a receipt's own `hash_self` claim does not verify (H4). Never
/// used to build an [`Anchor`] (see this module's own "Why the resolved
/// head's `Anchor` identity never changes" doc section) — purely an
/// `eprintln!` diagnostic payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HashVerificationDefect {
    /// The receipt carries no `hash_self` at all — an unsealed document
    /// (H4's own literal attack: drop a bare, hash-free JSON file naming a
    /// real code identifier in its evidence).
    Missing,
    /// `hash_self` is present but is not a plausible 64-hex-digit SHA-256
    /// digest string (see [`is_plausible_sha256_hex`]).
    Malformed,
    /// Neither Method B ([`ll_core::LatticeReceipt::compute_hash_self`])
    /// nor Method A ([`recover_unsealed_receipt_bytes`] + [`sha256_hex`])
    /// was even attempted for Method A because this receipt's origin FILE
    /// carries more than one receipt (a chain-array document) — this
    /// module's textual recovery only ever applies to a single JSON
    /// object, so a multi-receipt file is honestly reported unverifiable
    /// here rather than mis-attributing the whole array's bytes to one
    /// element. (Method B, which hashes the parsed value rather than file
    /// bytes, is unaffected by this and is always tried first regardless.)
    MultiReceiptOrigin,
    /// This receipt's origin file's raw bytes are no longer available to
    /// re-hash under Method A (should not occur in practice — every
    /// receipt this is called with was itself read into `file_bytes`
    /// moments earlier in the same [`ReceiptExtractor::extract_gate`]
    /// call — kept as a typed, honest outcome rather than a panic).
    OriginBytesUnavailable,
    /// `hash_self` is present and plausible, Method B did not match, and
    /// the receipt's raw text does not end in the exact shape every known
    /// minting tool produces (`hash_self` as the strict last key,
    /// two-space indent) — the canonical bytes Method A would need to
    /// re-hash cannot be recovered.
    CanonicalFormMismatch,
    /// Neither Method B nor Method A's recomputed digest matches the
    /// declared `hash_self` — a genuine tamper/forgery.
    Mismatch,
    /// [`verify_local_chain_from_head`]'s backward walk revisited a
    /// receipt already on its own walk — defensive: [`resolve_chain_head`]/
    /// [`check_chain_integrity`] already exclude a cycle reachable from a
    /// resolved UNIQUE head by construction, but this function never
    /// trusts that exclusion silently.
    Cycle,
}

/// `true` iff `candidate` is a plausible SHA-256 hex digest string: exactly
/// 64 ASCII hex digits. A purely structural pre-check — [`sha256_hex`]
/// itself, not this function, is the actual security boundary
/// ([`verify_receipt_hash_self`] never trusts a passing shape check alone).
fn is_plausible_sha256_hex(candidate: &str) -> bool {
    candidate.len() == 64 && candidate.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Recovers the exact byte sequence a receipt's OWN `hash_self` claims to
/// be the SHA-256 preimage of (Method A), from `text` — the raw, as-read
/// document text for the single JSON object that carries it. See this
/// module's own "H4 hardening" doc section for the empirical basis.
///
/// Every known minting tool (`gates/gate-ultramap.sh`'s `jq` recipe,
/// `scripts/fable_chain.py`'s `json.dumps(indent=2, ensure_ascii=False)`
/// recipe) renders `hash_self` as the top-level object's STRICT LAST key,
/// two-space-indented, then hashes the SAME object rendered WITHOUT that
/// key — a pure, deterministic function of (object content, formatting
/// options), so the rendered bytes for every OTHER field are byte-IDENTICAL
/// between the two renderings. Recovering the hashed bytes is therefore a
/// purely textual operation: strip the document's own trailing newline(s),
/// then strip the trailing `,\n  "hash_self": "<hash_self>"` fragment that
/// must immediately precede the top-level closing `}`. Returns `None` (a
/// disclosed, fail-closed "cannot verify" outcome — never a guess) if
/// `text` does not end in exactly this shape: a different indent,
/// `hash_self` appearing anywhere but last, a chain-array document, or any
/// other real-world formatting drift all fall through here honestly.
fn recover_unsealed_receipt_bytes(text: &str, hash_self: &str) -> Option<Vec<u8>> {
    let body = text.strip_suffix('\n').unwrap_or(text);
    let trailing_key = format!(",\n  \"hash_self\": \"{hash_self}\"\n}}");
    let prefix = body.strip_suffix(trailing_key.as_str())?;
    if prefix.is_empty() {
        return None;
    }
    let mut unsealed = String::with_capacity(prefix.len() + 2);
    unsealed.push_str(prefix);
    unsealed.push_str("\n}");
    Some(unsealed.into_bytes())
}

/// Verifies one receipt's `hash_self` claim (H4). Tries, in order:
///
/// 1. **Method B** — [`ll_core::LatticeReceipt::compute_hash_self`] (`ll_core`'s
///    OWN alphabetical/compact canonical form — exactly what
///    [`ll_core::ReceiptChain::append`] seals every receipt with).
///    Infallible for any well-formed receipt, and independent of how many
///    sibling receipts share this receipt's origin FILE (it hashes the
///    parsed VALUE, never file bytes) — tried first for exactly that
///    reason.
/// 2. **Method C** — order-preserving compact JSON over the exact raw receipt
///    object with `hash_self` removed. This verifies external extension
///    receipts in chain arrays (for example GATE-LL-SPIKE) without dropping
///    unknown fields. A module-local ordered value avoids changing unrelated
///    workspace serialization through `serde_json/preserve_order`.
/// 3. **Method A** — the real, on-disk indented minting recipe
///    ([`recover_unsealed_receipt_bytes`] + [`sha256_hex`]) — attempted for a
///    sole-contributor document after the two structured methods.
fn verify_receipt_hash_self(
    receipt: &LatticeReceipt,
    origin: &Path,
    file_bytes: &BTreeMap<PathBuf, Vec<u8>>,
    origin_is_sole_contributor: bool,
) -> Result<(), HashVerificationDefect> {
    let Some(hash_self) = receipt.hash_self.as_deref() else {
        return Err(HashVerificationDefect::Missing);
    };
    if !is_plausible_sha256_hex(hash_self) {
        return Err(HashVerificationDefect::Malformed);
    }

    if let Ok(computed) = receipt.compute_hash_self() {
        if computed == hash_self {
            return Ok(());
        }
    }

    if file_bytes
        .get(origin)
        .is_some_and(|bytes| verify_order_preserving_compact_hash(receipt, bytes, hash_self))
    {
        return Ok(());
    }

    if !origin_is_sole_contributor {
        return Err(HashVerificationDefect::MultiReceiptOrigin);
    }
    let Some(bytes) = file_bytes.get(origin) else {
        return Err(HashVerificationDefect::OriginBytesUnavailable);
    };
    let Ok(text) = std::str::from_utf8(bytes) else {
        return Err(HashVerificationDefect::OriginBytesUnavailable);
    };
    let Some(unsealed) = recover_unsealed_receipt_bytes(text, hash_self) else {
        return Err(HashVerificationDefect::CanonicalFormMismatch);
    };
    if sha256_hex(&unsealed) == hash_self {
        Ok(())
    } else {
        Err(HashVerificationDefect::Mismatch)
    }
}

/// Verifies an authority-bearing receipt against a raw-byte hash domain only.
/// Normalized Method B is intentionally forbidden here: its fallback parser
/// maps a typed `{kind,value}` link and a plain `"kind:value"` string to the
/// same [`LatticeReceipt`] value, so accepting Method B would let an un-hashed
/// representation swap acquire committed supersession authority.
fn verify_authority_receipt_hash_self(
    receipt: &LatticeReceipt,
    origin: &Path,
    file_bytes: &BTreeMap<PathBuf, Vec<u8>>,
    origin_is_sole_contributor: bool,
) -> Result<(), HashVerificationDefect> {
    let Some(hash_self) = receipt.hash_self.as_deref() else {
        return Err(HashVerificationDefect::Missing);
    };
    if !is_plausible_sha256_hex(hash_self) {
        return Err(HashVerificationDefect::Malformed);
    }
    let Some(bytes) = file_bytes.get(origin) else {
        return Err(HashVerificationDefect::OriginBytesUnavailable);
    };
    if verify_order_preserving_compact_hash(receipt, bytes, hash_self) {
        return Ok(());
    }
    if !origin_is_sole_contributor {
        return Err(HashVerificationDefect::MultiReceiptOrigin);
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return Err(HashVerificationDefect::OriginBytesUnavailable);
    };
    let Some(unsealed) = recover_unsealed_receipt_bytes(text, hash_self) else {
        return Err(HashVerificationDefect::CanonicalFormMismatch);
    };
    if sha256_hex(&unsealed) == hash_self {
        Ok(())
    } else {
        Err(HashVerificationDefect::Mismatch)
    }
}

/// Minimal JSON value that preserves object member order locally without
/// enabling `serde_json/preserve_order` process-wide (that feature changes
/// unrelated schema and hash serialization throughout the workspace).
#[derive(Debug, Clone)]
enum OrderedJsonValue {
    Null,
    Bool(bool),
    Number(serde_json::Number),
    String(String),
    Array(Vec<Self>),
    Object(Vec<(String, Self)>),
}

impl OrderedJsonValue {
    fn object_field(&self, name: &str) -> Option<&Self> {
        match self {
            Self::Object(fields) => fields.iter().find_map(|(key, value)| (key == name).then_some(value)),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(value) => Some(value),
            _ => None,
        }
    }

    fn remove_object_field(&mut self, name: &str) -> bool {
        let Self::Object(fields) = self else { return false };
        let Some(index) = fields.iter().position(|(key, _)| key == name) else { return false };
        fields.remove(index);
        true
    }
}

impl<'de> Deserialize<'de> for OrderedJsonValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct OrderedJsonVisitor;

        impl<'de> serde::de::Visitor<'de> for OrderedJsonVisitor {
            type Value = OrderedJsonValue;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a JSON value with unique object members")
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(OrderedJsonValue::Null)
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(OrderedJsonValue::Null)
            }

            fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
                Ok(OrderedJsonValue::Bool(value))
            }

            fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
                Ok(OrderedJsonValue::Number(value.into()))
            }

            fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
                Ok(OrderedJsonValue::Number(value.into()))
            }

            fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                serde_json::Number::from_f64(value)
                    .map(OrderedJsonValue::Number)
                    .ok_or_else(|| serde::de::Error::custom("non-finite JSON number"))
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
                Ok(OrderedJsonValue::String(value.to_string()))
            }

            fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
                Ok(OrderedJsonValue::String(value))
            }

            fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let mut values = Vec::new();
                while let Some(value) = sequence.next_element::<OrderedJsonValue>()? {
                    values.push(value);
                }
                Ok(OrderedJsonValue::Array(values))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut fields = Vec::new();
                let mut seen = BTreeSet::new();
                while let Some(key) = map.next_key::<String>()? {
                    if !seen.insert(key.clone()) {
                        return Err(serde::de::Error::custom(format!("duplicate JSON member '{key}'")));
                    }
                    fields.push((key, map.next_value::<OrderedJsonValue>()?));
                }
                Ok(OrderedJsonValue::Object(fields))
            }
        }

        deserializer.deserialize_any(OrderedJsonVisitor)
    }
}

impl Serialize for OrderedJsonValue {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self {
            Self::Null => serializer.serialize_unit(),
            Self::Bool(value) => serializer.serialize_bool(*value),
            Self::Number(value) => value.serialize(serializer),
            Self::String(value) => serializer.serialize_str(value),
            Self::Array(values) => {
                let mut sequence = serializer.serialize_seq(Some(values.len()))?;
                for value in values {
                    sequence.serialize_element(value)?;
                }
                sequence.end()
            }
            Self::Object(fields) => {
                let mut map = serializer.serialize_map(Some(fields.len()))?;
                for (key, value) in fields {
                    map.serialize_entry(key, value)?;
                }
                map.end()
            }
        }
    }
}

/// Verifies an extension receipt against an order-preserving compact JSON
/// canonicalization of its exact raw object. The raw document may be a single
/// object or a chain array; exactly one object must match both `id` and the
/// stored `hash_self`. Unknown extension fields remain in insertion order.
fn verify_order_preserving_compact_hash(
    receipt: &LatticeReceipt,
    bytes: &[u8],
    expected_hash: &str,
) -> bool {
    let Ok(document) = serde_json::from_slice::<OrderedJsonValue>(bytes) else {
        return false;
    };
    let values: Vec<&OrderedJsonValue> = match &document {
        OrderedJsonValue::Array(items) => items.iter().collect(),
        value => vec![value],
    };
    let mut matches = values.into_iter().filter(|value| {
        value.object_field("id").and_then(OrderedJsonValue::as_str) == Some(receipt.id.as_str())
            && value.object_field("hash_self").and_then(OrderedJsonValue::as_str) == Some(expected_hash)
    });
    let Some(candidate) = matches.next() else { return false };
    if matches.next().is_some() {
        return false;
    }
    let mut unsealed = candidate.clone();
    if !unsealed.remove_object_field("hash_self") {
        return false;
    }
    serde_json::to_vec(&unsealed)
        .ok()
        .is_some_and(|canonical| sha256_hex(&canonical) == expected_hash)
}

/// Walks the LOCAL predecessor chain starting at `head_index` (H4's own
/// "verify the `hash_prev` linkage where a predecessor exists"): verifies
/// [`verify_receipt_hash_self`] for the head itself, then for every LOCAL
/// predecessor reachable by repeatedly resolving `hash_prev` against
/// another LOCAL receipt's `hash_self` — never an external or genesis
/// predecessor (out of this function's remit, exactly like
/// [`check_chain_integrity`]'s own documented scope). Stops the first time
/// a step's `hash_prev` does not resolve locally (a genuine chain root, or
/// the boundary of this gate's own local segment). A defensive `visited`
/// guard refuses to loop more than `receipts.len()` times even though
/// [`check_chain_integrity`]/[`resolve_chain_head`] already exclude a
/// cycle reachable from a resolved UNIQUE head by construction — this
/// function never trusts that exclusion silently.
fn verify_local_chain_from_head(
    receipts: &[LatticeReceipt],
    origins: &[PathBuf],
    file_bytes: &BTreeMap<PathBuf, Vec<u8>>,
    head_index: usize,
    eligible: &[bool],
) -> Result<(), HashVerificationDefect> {
    let mut origin_counts: BTreeMap<&Path, usize> = BTreeMap::new();
    for origin in origins {
        *origin_counts.entry(origin.as_path()).or_insert(0_usize) += 1;
    }
    // SHO lens-3 round-6 HIGH: the predecessor-ownership map is restricted to
    // COMMITTED-eligible receipts. Without this, a committed head's `hash_prev`
    // could resolve into an UNCOMMITTED receipt merely CLAIMING that hash_self,
    // whose own (invalid) hash then fails verification and ERASES the committed
    // head's real edges — evidence suppression by a working-tree-only file. An
    // ineligible receipt now simply does not own any hash for predecessor
    // resolution, so a `hash_prev` naming one is treated as an EXTERNAL
    // predecessor (walk stops cleanly). This is safe because a predecessor's
    // evidence never reaches `attestation_corpus` — only the head's does — so
    // stopping early at an uncommitted predecessor cannot fabricate authority;
    // it only refuses to let an uncommitted file participate in verification.
    // `unwrap_or(false)` is fail-closed on any length mismatch.
    let owner_of_hash: BTreeMap<&str, usize> = receipts
        .iter()
        .enumerate()
        .filter(|(index, _)| eligible.get(*index).copied().unwrap_or(false))
        .filter_map(|(index, receipt)| receipt.hash_self.as_deref().map(|hash| (hash, index)))
        .collect();

    let mut visited: BTreeSet<usize> = BTreeSet::new();
    let mut current = head_index;
    loop {
        if !visited.insert(current) {
            return Err(HashVerificationDefect::Cycle);
        }
        let Some(current_receipt) = receipts.get(current) else {
            return Err(HashVerificationDefect::OriginBytesUnavailable);
        };
        let Some(origin) = origins.get(current) else {
            return Err(HashVerificationDefect::OriginBytesUnavailable);
        };
        let origin = origin.as_path();
        let sole_contributor = origin_counts.get(origin).copied() == Some(1);
        verify_receipt_hash_self(current_receipt, origin, file_bytes, sole_contributor)?;

        let Some(prev_hash) = current_receipt.hash_prev.as_deref() else {
            return Ok(());
        };
        match owner_of_hash.get(prev_hash) {
            Some(&owner_index) => current = owner_index,
            None => return Ok(()),
        }
    }
}

// ============================================================================
// P0 hardening: committed-at-HEAD verification (see this module's own "P0
// hardening" doc section — a self-hash is integrity, never authentication).
// ============================================================================

/// One way a resolved head's own origin file can fail to qualify as
/// COMMITTED authority (P0 hardening). Never used to build an
/// [`crate::anchor::Anchor`] (see this module's own "Why the resolved
/// head's `Anchor` identity never changes" doc section) — purely an
/// `eprintln!` diagnostic payload, exactly like [`HashVerificationDefect`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CommitVerificationDefect {
    /// The origin file's repo-relative path is not valid UTF-8, so this
    /// module cannot even ask git whether it is tracked at `HEAD` —
    /// refused exactly as if it were untracked (fail-closed on ambiguity,
    /// never a silent pass). No real receipt path in this repository is
    /// non-UTF-8 (every gate directory name and every receipt file name
    /// this crate has ever observed is plain ASCII); this variant exists
    /// only so the check can never panic on a pathological one instead of
    /// refusing honestly.
    PathNotRepresentable,
    /// This receipt's working-tree bytes were not retained in `file_bytes`
    /// (should not occur in practice — every receipt this is called with
    /// was itself read into `file_bytes` moments earlier in the same
    /// [`ReceiptExtractor::extract_gate`] call — kept as a typed, honest
    /// outcome rather than a panic, mirroring
    /// [`HashVerificationDefect::OriginBytesUnavailable`]).
    OriginBytesUnavailable,
    /// [`crate::repo::RepoAt::read_blob_at_head`] reports this path is NOT
    /// tracked at `HEAD` at all — the file exists only in the working
    /// tree. This is the literal working-tree-drop attack this hardening
    /// pass closes: dropping a new file into the working tree is not
    /// writing to git history, no matter how self-consistent its
    /// `hash_self` is.
    NotTrackedAtHead,
    /// The path IS tracked at `HEAD`, but the working-tree bytes this
    /// extractor actually read differ from the committed blob's bytes — a
    /// tracked-but-locally-modified receipt is exactly as unauthoritative
    /// as a wholly uncommitted one. Without this check, a working-tree
    /// edit to a real, committed receipt could rewrite its evidence (or
    /// re-target its `hash_prev`) and, so long as the edit also carries a
    /// self-consistent `hash_self`, would still pass H4 — this closes that
    /// gap too, not merely the "brand new file" shape of the attack.
    WorkingTreeDiffersFromHead,
}

/// Verifies the resolved head's own origin file is COMMITTED authority,
/// not merely present on disk (P0 hardening — see this module's own "P0
/// hardening" doc section). Requires BOTH: (1) `origin` is tracked at
/// `repo`'s pinned `HEAD` at all — [`crate::repo::RepoAt::read_blob_at_head`]
/// returning `Ok(None)` refuses outright — and (2) the working-tree bytes
/// this extractor actually read for `origin` (`file_bytes`) byte-for-byte
/// match the committed blob [`crate::repo::RepoAt::read_blob_at_head`]
/// returns.
///
/// This deliberately does NOT extend to `origin`'s LOCAL predecessors in
/// the H4 walk (only the resolved head's own file is checked here): a
/// predecessor's evidence never reaches [`attestation_corpus`] — only the
/// head's own evidence does — so a predecessor's committed-status has no
/// bearing on what this crate ever asserts. [`check_chain_integrity`]'s
/// ownership/multiplicity check already refuses the one scenario where a
/// predecessor's presence COULD matter (an attacker forging a new local
/// predecessor to hijack topology resolution), independent of anyone's
/// committed-status.
///
/// # Errors
///
/// The outer [`Result`] carries [`UltramapError`] only if
/// [`crate::repo::RepoAt::read_blob_at_head`] itself fails for a reason
/// OTHER than "not tracked" (a genuine git I/O failure) — propagated
/// exactly like any other real I/O failure elsewhere in this module (an
/// unsafe symlink, a genuine read failure). The inner `Result` carries a
/// typed [`CommitVerificationDefect`] for "not tracked" or "tracked but
/// modified", neither of which aborts extraction — the caller
/// ([`edges_for_verified_head`]) discloses either via `eprintln!` and
/// simply mints no edge, exactly like an H4 hash-verification refusal.
fn verify_head_committed_at_head(
    repo: &RepoAt,
    origin: &Path,
    file_bytes: &BTreeMap<PathBuf, Vec<u8>>,
) -> Result<Result<(), CommitVerificationDefect>, UltramapError> {
    let Some(rel_path) = origin.to_str() else {
        return Ok(Err(CommitVerificationDefect::PathNotRepresentable));
    };
    let Some(worktree_bytes) = file_bytes.get(origin) else {
        return Ok(Err(CommitVerificationDefect::OriginBytesUnavailable));
    };
    match repo.read_blob_at_head(rel_path)? {
        None => Ok(Err(CommitVerificationDefect::NotTrackedAtHead)),
        Some(committed_bytes) => {
            if &committed_bytes == worktree_bytes {
                Ok(Ok(()))
            } else {
                Ok(Err(CommitVerificationDefect::WorkingTreeDiffersFromHead))
            }
        }
    }
}

// ============================================================================
// A dependency-free SHA-256 (FIPS 180-4) — Method A's hashing primitive.
// ============================================================================

/// SHA-256 initial hash values (FIPS 180-4 §5.3.3) — the first 32 bits of
/// the fractional parts of the square roots of the first 8 primes.
const SHA256_INITIAL_STATE: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// SHA-256 round constants (FIPS 180-4 §4.2.2) — the first 32 bits of the
/// fractional parts of the cube roots of the first 64 primes.
const SHA256_ROUND_CONSTANTS: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// Pads `input` per FIPS 180-4 §5.1.1 (a single `0x80` byte, zero bytes up
/// to a `56 mod 64` boundary, then the original bit length as a big-endian
/// `u64`) and returns the padded buffer — always a non-zero multiple of 64
/// bytes.
fn sha256_padded(input: &[u8]) -> Vec<u8> {
    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(input.len() + 72);
    padded.extend_from_slice(input);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    padded
}

/// Computes the 32-byte SHA-256 digest of `input` (FIPS 180-4) — this
/// module's own, dependency-free implementation.
///
/// # Why hand-rolled, not a crate dependency
///
/// [`verify_receipt_hash_self`]'s Method A needs a general-purpose SHA-256
/// over an arbitrary byte string [`recover_unsealed_receipt_bytes`]
/// recovers, but this crate's `Cargo.toml` (a different fiber's lease, out
/// of scope for this hardening pass) carries neither a `sha2` dependency
/// nor reachable access to `ll_core::hashutil::sha256_hex` (a `mod
/// hashutil;` item — never `pub`, never re-exported from `ll_core::lib.rs`'s
/// `pub use` list). [`blake3`] IS already a dependency, but every real
/// committed receipt's `hash_self` is self-documented
/// (`gates/receipts/gate-ll-4/GATE-LL-4-0001-pass.json`'s own
/// `hash_method` field, `scripts/fable_chain.py`'s own
/// `compute_hash_self`) as a SHA-256 hex digest — a different, incompatible
/// algorithm no BLAKE3 recomputation could ever match. This function
/// therefore implements the standard FIPS 180-4 SHA-256 compression
/// function directly: a closed, well-known, side-effect-free algorithm
/// over a fixed message schedule, verified against the standard's own
/// published test vectors (`sha256_hex_matches_the_nist_known_answer_
/// vectors`) plus empirically against every real, `hash_self`-bearing
/// receipt currently committed under `gates/receipts/**/*.json`
/// (`real_repo_every_hash_self_bearing_receipt_recomputes_or_is_
/// disclosed`).
#[allow(clippy::many_single_char_names)] // mirrors FIPS 180-4's own a..h register names verbatim.
fn sha256(input: &[u8]) -> [u8; 32] {
    let mut state = SHA256_INITIAL_STATE;
    let padded = sha256_padded(input);

    for block in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (word, chunk) in w.iter_mut().take(16).zip(block.chunks_exact(4)) {
            *word = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }

        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h) =
            (state[0], state[1], state[2], state[3], state[4], state[5], state[6], state[7]);

        for (round_constant, word) in SHA256_ROUND_CONSTANTS.iter().zip(w.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(*round_constant).wrapping_add(*word);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    let mut digest = [0u8; 32];
    for (chunk, word) in digest.chunks_exact_mut(4).zip(state.iter()) {
        chunk.copy_from_slice(&word.to_be_bytes());
    }
    digest
}

/// Hex-encodes [`sha256`]'s digest (lowercase, matching every real
/// committed receipt's own `hash_self` rendering).
fn sha256_hex(input: &[u8]) -> String {
    const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";
    let digest = sha256(input);
    let mut hex = String::with_capacity(64);
    for byte in digest {
        hex.push(char::from(HEX_DIGITS[usize::from(byte >> 4)]));
        hex.push(char::from(HEX_DIGITS[usize::from(byte & 0x0f)]));
    }
    hex
}

// ============================================================================
// Tests.
// ============================================================================

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    use ll_core::{Evidence, PermissionClass, ReceiptChain, ReceiptId, Verdict};

    use super::{
        admit_committed_receipt_size, attestation_corpus, bare_item_name, build_code_vocabulary, chain_fork_anchor, chain_fork_content_digest,
        chain_fork_normalized_name, chain_integrity_violation_anchor, chain_integrity_violation_content_digest,
        chain_integrity_violation_normalized_name, check_chain_integrity, collect_committed_supersession_declarations,
        committed_eligibility, extract_identifier_tokens, file_stem_of, find_chain_head,
        is_accepted_schema, is_json_file, is_plausible_sha256_hex, looks_like_a_receipt_document,
        parse_committed_receipt_file, parse_receipt_file, parse_supersedes_value,
        reconcile_committed_supersessions,
        receipt_head_candidate_indexes, recover_unsealed_receipt_bytes, resolve_chain_head,
        resolve_chain_head_committed_first, resolve_chain_head_excluding,
        resolve_identifier_edge_targets, sha256_hex, verify_authority_receipt_hash_self,
        verify_head_committed_at_head, verify_local_chain_from_head,
        verify_order_preserving_compact_hash, verify_receipt_hash_self,
        word_boundary_contains, ChainIntegrityDefect, CodeVocabulary, CommitVerificationDefect,
        CommittedRawLink, CommittedReceiptMetadata, CommittedSupersessionDefect,
        HashVerificationDefect, HeadResolution, LatticeReceipt, ReceiptExtractor, CHAIN_FORK_MARKER,
        CHAIN_INTEGRITY_MARKER, FABLE_RECEIPT_SCHEMA, MAX_ATTESTATION_CORPUS_BYTES,
        MAX_ATTESTATION_EVIDENCE_ENTRIES, MAX_ATTESTATION_TOKENS,
        MAX_RECEIPT_FILES_PER_GATE, MAX_RECEIPT_FILE_BYTES, MAX_RECEIPT_GATES,
        MAX_TOTAL_RECEIPT_BYTES, MAX_TOTAL_RECEIPT_FILES,
    };
    use crate::anchor::{blake3_len_framed, content_digest_of_region, AnchorKind, Confidence, Locator, Surface, VersionedSurface};
    use crate::edge::{Provenance, Relation};
    use crate::error::UltramapError;
    use crate::extract::code::CodeExtractor;
    use crate::extract::SurfaceExtractor;
    use crate::repo::{ReadCapability, RepoAt};

    // ------------------------------------------------------------------
    // Scratch git repo + scratch receipts-tree helpers. Mirrors the
    // `ScratchRepo`/`scratch_dir` idiom already used by `repo.rs`/`fdio.rs`/
    // `extract/mod.rs`'s own tests (no `tempfile` dep; each fiber owns its
    // own fixtures, never shares another file's private test helpers).
    // ------------------------------------------------------------------

    static SCRATCH_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn scratch_dir(label: &str) -> PathBuf {
        let n = SCRATCH_COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("ll-ultramap-receipt-test-{label}-{n}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create scratch dir");
        dir
    }

    fn cleanup(dir: &Path) {
        let _ = std::fs::remove_dir_all(dir);
    }

    fn run_git(cwd: &Path, args: &[&str]) -> std::process::Output {
        Command::new("git")
            .args([
                "-c",
                "user.name=ll-ultramap-receipt-test",
                "-c",
                "user.email=receipt-test@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "init.defaultBranch=main",
            ])
            .args(args)
            .current_dir(cwd)
            .output()
            .unwrap_or_else(|e| panic!("spawn git {args:?}: {e}"))
    }

    /// A fresh scratch git repo (one seed commit) plus its discovered
    /// [`RepoAt`] handle and a [`ReadCapability`] opened over it.
    /// `ReceiptExtractor` never reads from `root` itself via a raw path
    /// (its `receipts_root` is a repo-relative sub-path supplied
    /// independently) — this exists purely to give tests a real, valid
    /// capability to pass to `extract`. Carries no `Cargo.toml`, so
    /// [`build_code_vocabulary`] always degrades empty for it.
    fn seeded_repo(label: &str) -> (PathBuf, RepoAt, ReadCapability) {
        let root = scratch_dir(label);
        let init = run_git(&root, &["init", "--quiet"]);
        assert!(init.status.success(), "git init failed: {}", String::from_utf8_lossy(&init.stderr));
        std::fs::write(root.join("seed.txt"), b"seed").expect("write seed file");
        let add = run_git(&root, &["add", "-A"]);
        assert!(add.status.success(), "git add failed: {}", String::from_utf8_lossy(&add.stderr));
        let commit = run_git(&root, &["commit", "--quiet", "--allow-empty", "-m", "seed"]);
        assert!(commit.status.success(), "git commit failed: {}", String::from_utf8_lossy(&commit.stderr));
        let repo = RepoAt::discover(&root).expect("discover scratch repo");
        let cap = repo.open_read_capability().expect("open read capability");
        (root, repo, cap)
    }

    const WORKSPACE_MANIFEST: &str = "[workspace]\nmembers = [\"crates/fixture-pkg\"]\nresolver = \"2\"\n";
    const MEMBER_MANIFEST: &str = "[package]\nname = \"fixture-pkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n";

    /// A minimal `src/lib.rs` written into every seeded member crate so
    /// `cargo metadata` recognizes the package as having a real target.
    const LIB_RS_PLACEHOLDER: &str = "//! fixture crate root (required so `cargo metadata` recognizes a target).\n";

    /// A scratch git repo shaped like the real habitat workspace (a
    /// `[workspace]` root manifest + one member crate under
    /// `crates/fixture-pkg/`) with `src_relpath` additionally committed
    /// carrying `src_contents` — real enough for a real [`CodeExtractor`]
    /// pass to find real anchors. Returns the root path (for building a
    /// co-located `gates/receipts/` tree) plus the discovered [`RepoAt`]
    /// and an opened [`ReadCapability`].
    fn seeded_workspace_repo_with_code(label: &str, src_relpath: &str, src_contents: &str) -> (PathBuf, RepoAt, ReadCapability) {
        let root = scratch_dir(label);
        let init = run_git(&root, &["init", "--quiet"]);
        assert!(init.status.success(), "git init failed: {}", String::from_utf8_lossy(&init.stderr));
        std::fs::write(root.join("Cargo.toml"), WORKSPACE_MANIFEST).expect("write workspace manifest");
        let member_root = root.join("crates/fixture-pkg");
        std::fs::create_dir_all(member_root.join("src")).expect("mkdir member src");
        std::fs::write(member_root.join("Cargo.toml"), MEMBER_MANIFEST).expect("write member manifest");
        std::fs::write(member_root.join("src/lib.rs"), LIB_RS_PLACEHOLDER).expect("write placeholder lib.rs");
        let src_path = member_root.join(src_relpath);
        if let Some(parent) = src_path.parent() {
            std::fs::create_dir_all(parent).expect("mkdir src parent");
        }
        std::fs::write(&src_path, src_contents).expect("write source file");
        let add = run_git(&root, &["add", "-A"]);
        assert!(add.status.success(), "git add failed: {}", String::from_utf8_lossy(&add.stderr));
        let commit = run_git(&root, &["commit", "--quiet", "-m", "seed workspace with code"]);
        assert!(commit.status.success(), "git commit failed: {}", String::from_utf8_lossy(&commit.stderr));
        let repo = RepoAt::discover(&root).expect("discover scratch workspace repo");
        let cap = repo.open_read_capability().expect("open read capability");
        (root, repo, cap)
    }

    fn write_gate_file(gate_dir: &Path, filename: &str, contents: &str) {
        std::fs::create_dir_all(gate_dir).expect("mkdir gate dir");
        std::fs::write(gate_dir.join(filename), contents).expect("write receipt file");
    }

    /// Commits every currently-uncommitted change under `root` (`git add
    /// -A` + `git commit`) and returns a freshly re-discovered [`RepoAt`]
    /// pinned at the new `HEAD` -- the test-side counterpart of a real
    /// caller who actually ships a receipt through source control.
    /// Required by every fixture below that expects [`ReceiptExtractor`]
    /// to mint a real `Attests`/`Receipts` edge from a [`sealed_receipt`]/
    /// [`build_linked_chain`] fixture written via [`write_gate_file`]:
    /// [`verify_head_committed_at_head`] (P0 hardening -- see this
    /// module's own "P0 hardening" doc section) now refuses to attest a
    /// receipt that is merely present on disk, however internally
    /// self-consistent its `hash_self` is, unless it is actually committed
    /// at `HEAD`. Callers MUST rebind their `repo` local to this
    /// function's return value -- the old `RepoAt` remains pinned at the
    /// pre-commit `HEAD` and would still see the new file as untracked.
    fn commit_gate_files(root: &Path, message: &str) -> RepoAt {
        let add = run_git(root, &["add", "-A"]);
        assert!(add.status.success(), "git add failed: {}", String::from_utf8_lossy(&add.stderr));
        let commit = run_git(root, &["commit", "--quiet", "-m", message]);
        assert!(commit.status.success(), "git commit failed: {}", String::from_utf8_lossy(&commit.stderr));
        RepoAt::discover(root).expect("re-discover the scratch repo after committing gate files")
    }

    /// Commits ONLY the specific `rel_paths` (repository-relative,
    /// forward-slash) currently present under `root` -- unlike
    /// [`commit_gate_files`], every OTHER currently-uncommitted change
    /// under `root` is left untouched (still untracked/uncommitted). Used
    /// by the one P0 test that needs a receipt's LOCAL PREDECESSOR to
    /// remain deliberately uncommitted while its HEAD is committed,
    /// proving [`verify_head_committed_at_head`] really is scoped to the
    /// resolved head's own origin file alone (see that function's own doc
    /// comment).
    fn commit_specific_files(root: &Path, rel_paths: &[&str], message: &str) -> RepoAt {
        let mut add_args: Vec<&str> = vec!["add", "--"];
        add_args.extend(rel_paths.iter().copied());
        let add = run_git(root, &add_args);
        assert!(add.status.success(), "git add failed: {}", String::from_utf8_lossy(&add.stderr));
        let commit = run_git(root, &["commit", "--quiet", "-m", message]);
        assert!(commit.status.success(), "git commit failed: {}", String::from_utf8_lossy(&commit.stderr));
        RepoAt::discover(root).expect("re-discover the scratch repo after committing specific gate files")
    }

    fn sample_receipt(id: &str, evidence: Vec<Evidence>) -> LatticeReceipt {
        LatticeReceipt::new(
            ReceiptId::new(id).expect("valid receipt id"),
            "2026-07-11T00:00:00Z",
            "f11-test",
            "test.action",
            PermissionClass::Read,
            Verdict::Pass,
            evidence,
        )
        .expect("valid receipt")
    }

    /// Builds `n` sequentially hash-chained receipts via a real
    /// [`ReceiptChain`] (never hand-typed hash strings) — `evidence[i]` is
    /// the `i`th receipt's evidence list. A large `checkpoint_interval`
    /// keeps `ReceiptChain` from inserting a Merkle-anchor receipt of its
    /// own, so the returned vec is exactly the `n` receipts requested.
    fn build_linked_chain(prefix: &str, evidence: Vec<Vec<Evidence>>) -> Vec<LatticeReceipt> {
        let mut chain = ReceiptChain::new(1000).expect("valid checkpoint interval");
        for (i, ev) in evidence.into_iter().enumerate() {
            let receipt = sample_receipt(&format!("{prefix}-{}", i + 1), ev);
            chain.append(receipt).expect("append receipt");
        }
        chain.receipts().to_vec()
    }

    /// Builds a single, H4-sealed receipt (`hash_self` set via a real
    /// [`ReceiptChain::append`] call, therefore verifiable through this
    /// module's Method B — see `verify_receipt_hash_self`'s own doc) with
    /// the EXACT `id`/`evidence` requested. Unlike [`build_linked_chain`],
    /// which appends a caller-chosen `{prefix}-{n}` suffix, this preserves
    /// the literal id string every E2E fixture below already asserts
    /// against elsewhere. Every test in this module that writes a receipt
    /// to disk and expects a REAL `Attests`/`Receipts` edge (H4 hardening)
    /// must use this helper instead of the bare, unsealed [`sample_receipt`]
    /// — an unsealed receipt can no longer ever attest (see this module's
    /// own "H4 hardening" doc section); tests that specifically probe a
    /// broken/forked/duplicate chain, or the pure unit-level helper
    /// functions directly, are unaffected and keep using [`sample_receipt`].
    fn sealed_receipt(id: &str, evidence: Vec<Evidence>) -> LatticeReceipt {
        let mut chain = ReceiptChain::new(1000).expect("valid checkpoint interval");
        chain.append(sample_receipt(id, evidence)).expect("append receipt");
        chain.receipts()[0].clone()
    }

    fn sealed_receipt_with_links(id: &str, links: Vec<String>) -> LatticeReceipt {
        let mut receipt = sample_receipt(id, vec![]);
        receipt.links = links;
        let mut chain = ReceiptChain::new(1000).expect("valid checkpoint interval");
        chain.append(receipt).expect("append receipt with links");
        chain.receipts()[0].clone()
    }

    fn committed_metadata(id: &str, gate: &str, links: Vec<CommittedRawLink>) -> CommittedReceiptMetadata {
        CommittedReceiptMetadata {
            id: ReceiptId::new(id).expect("valid committed metadata id"),
            gate: Some(gate.to_string()),
            links,
        }
    }

    fn supersedes_link(value: &str) -> CommittedRawLink {
        CommittedRawLink::KindValue {
            kind: "supersedes".to_string(),
            value: value.to_string(),
            extra_members: BTreeSet::new(),
        }
    }

    fn raw_link_value(link: &CommittedRawLink) -> serde_json::Value {
        match link {
            CommittedRawLink::Plain(value) => serde_json::Value::String(value.clone()),
            CommittedRawLink::KindValue {
                kind,
                value,
                extra_members,
            } => {
                let mut object = serde_json::Map::new();
                object.insert("kind".to_string(), serde_json::Value::String(kind.clone()));
                object.insert("value".to_string(), serde_json::Value::String(value.clone()));
                for member in extra_members {
                    object.insert(member.clone(), serde_json::Value::Null);
                }
                serde_json::Value::Object(object)
            }
        }
    }

    /// Re-seals one synthetic supersession source over the exact typed raw
    /// object used by Policy A. Topology unit fixtures begin with Method-B
    /// receipts for convenience; production authority must not.
    fn raw_bind_fixture_source(
        receipt: &mut LatticeReceipt,
        metadata: &CommittedReceiptMetadata,
    ) -> Vec<u8> {
        receipt.hash_self = None;
        let mut document = serde_json::to_value(&*receipt).expect("serialize fixture source");
        let object = document.as_object_mut().expect("fixture source object");
        if let Some(gate) = &metadata.gate {
            object.insert("gate".to_string(), serde_json::Value::String(gate.clone()));
        }
        object.insert(
            "links".to_string(),
            serde_json::Value::Array(metadata.links.iter().map(raw_link_value).collect()),
        );
        let preimage = serde_json::to_vec(&document).expect("serialize authority preimage");
        let hash_self = sha256_hex(&preimage);
        receipt.hash_self = Some(hash_self.clone());
        document
            .as_object_mut()
            .expect("fixture source object")
            .insert("hash_self".to_string(), serde_json::Value::String(hash_self));
        serde_json::to_vec(&document).expect("serialize sealed authority source")
    }

    fn reconcile_fixture(
        gate: &str,
        receipts: &[LatticeReceipt],
        metadata: &[CommittedReceiptMetadata],
    ) -> Result<BTreeSet<usize>, CommittedSupersessionDefect> {
        let mut receipts = receipts.to_vec();
        let origins: Vec<PathBuf> = (0..receipts.len())
            .map(|index| PathBuf::from(format!("gates/receipts/{gate}/{index}.json")))
            .collect();
        let original_heads = receipt_head_candidate_indexes(&receipts);
        let declarations = collect_committed_supersession_declarations(metadata).unwrap_or_default();
        let mut file_bytes = BTreeMap::new();
        for (source_index, _) in declarations {
            let source_is_method_b_valid = receipts[source_index]
                .hash_self
                .as_deref()
                .zip(receipts[source_index].compute_hash_self().ok().as_deref())
                .is_some_and(|(stored, computed)| stored == computed);
            if original_heads.contains(&source_index) && source_is_method_b_valid {
                let bytes = raw_bind_fixture_source(&mut receipts[source_index], &metadata[source_index]);
                file_bytes.insert(origins[source_index].clone(), bytes);
            }
        }
        reconcile_committed_supersessions(gate, &receipts, metadata, &origins, &file_bytes)
    }

    fn fixtures_receipts_dir() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/f11/gates/receipts")
    }

    /// Discovers the real repository from inside the fixture directory.
    /// `RepoAt::discover` intentionally pins the actual git top level (never
    /// an arbitrary nested cwd), so Section I pairs this handle with
    /// [`fixtures_extractor`]'s explicit repo-relative fixture root.
    fn fixtures_repo() -> RepoAt {
        RepoAt::discover(&fixtures_receipts_dir()).expect("discover the repository from the fixtures dir")
    }

    fn fixtures_extractor() -> ReceiptExtractor {
        ReceiptExtractor::new(PathBuf::from("crates/ll-ultramap/tests/fixtures/f11/gates/receipts"))
    }

    /// The real `loom-lattice-habitat` workspace root (two levels up from
    /// this crate's manifest directory), used ONLY by the small handful of
    /// tests that read a REAL, already-committed `gates/receipts/**/*.json`
    /// file to prove the lenient `links` fallback (or the ignored real-repo
    /// end-to-end test) against actual ground truth.
    fn real_workspace_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap_or_else(|e| {
            panic!("the loom-lattice-habitat workspace root must resolve from CARGO_MANIFEST_DIR: {e}")
        })
    }

    /// The digest formula [`ReceiptExtractor::extract_gate`] uses for a
    /// healthy, resolved head: the crate-wide raw-bytes content-digest rule
    /// (`content_digest_of_region`, a PLAIN unframed BLAKE3 hash) over the
    /// EXACT bytes of the file that contributed the head receipt (L2#3) —
    /// never a formula over `hash_self` alone, and never length-framed
    /// (`resolve.rs::stamp_freshness`'s re-derivation must be able to
    /// reproduce this exact value from raw bytes alone).
    fn expected_head_digest_from_bytes(bytes: &[u8]) -> [u8; 32] {
        content_digest_of_region(bytes, None)
    }

    // ======================================================================
    // A: isolated helper-function unit tests (no IO) -- pure topology.
    // ======================================================================

    #[test]
    fn find_chain_head_empty_input_is_none() {
        assert!(find_chain_head(&[]).is_none());
    }

    #[test]
    fn find_chain_head_single_unsealed_receipt_is_its_own_head() {
        let r = sample_receipt("fch-1", vec![]);
        let head = find_chain_head(std::slice::from_ref(&r)).expect("single receipt is its own head");
        assert_eq!(head.id, r.id);
    }

    #[test]
    fn find_chain_head_single_sealed_receipt_no_successor_is_head() {
        let chain = build_linked_chain("fch-sealed", vec![vec![]]);
        let head = find_chain_head(&chain).expect("sole sealed receipt is the head");
        assert_eq!(head.id, chain[0].id);
    }

    #[test]
    fn find_chain_head_two_linked_receipts_head_is_the_latter() {
        let chain = build_linked_chain("fch-two", vec![vec![], vec![]]);
        let head = find_chain_head(&chain).expect("exactly one head");
        assert_eq!(head.id, chain[1].id, "the receipt with no successor must be the later one");
    }

    #[test]
    fn find_chain_head_three_linked_receipts_head_is_the_last() {
        let chain = build_linked_chain("fch-three", vec![vec![], vec![], vec![]]);
        let head = find_chain_head(&chain).expect("exactly one head");
        assert_eq!(head.id, chain[2].id);
    }

    #[test]
    fn find_chain_head_two_unlinked_receipts_is_ambiguous_none() {
        let a = sample_receipt("fch-unlinked-a", vec![]);
        let b = sample_receipt("fch-unlinked-b", vec![]);
        assert!(find_chain_head(&[a, b]).is_none(), "two independent, unsealed receipts must be ambiguous");
    }

    #[test]
    fn find_chain_head_cycle_is_none() {
        let mut a = sample_receipt("fch-cycle-a", vec![]);
        let mut b = sample_receipt("fch-cycle-b", vec![]);
        a.hash_self = Some("a".repeat(64));
        b.hash_self = Some("b".repeat(64));
        a.hash_prev = Some("b".repeat(64));
        b.hash_prev = Some("a".repeat(64));
        assert!(find_chain_head(&[a, b]).is_none(), "a two-cycle must yield zero heads, never an arbitrary pick");
    }

    #[test]
    fn find_chain_head_two_receipts_sharing_a_predecessor_is_ambiguous_none() {
        // The real, ground-truth shape `gates/receipts/gate-ll-9/` and
        // `gates/receipts/gate-ll-seal/` both actually carry: two receipts
        // that both name the SAME external hash_prev, neither referenced
        // as the other's successor -- a genuine fork, never an arbitrary
        // pick.
        let mut a = sample_receipt("fch-fork-a", vec![]);
        let mut b = sample_receipt("fch-fork-b", vec![]);
        a.hash_self = Some("a".repeat(64));
        b.hash_self = Some("b".repeat(64));
        a.hash_prev = Some("shared-predecessor".repeat(4));
        b.hash_prev = Some("shared-predecessor".repeat(4));
        assert!(find_chain_head(&[a, b]).is_none(), "two receipts forked off one shared predecessor must be ambiguous");
    }

    #[test]
    fn find_chain_head_is_a_pure_function_same_input_same_output() {
        let chain = build_linked_chain("fch-pure", vec![vec![], vec![]]);
        let first = find_chain_head(&chain).map(|r| r.id.as_str().to_string());
        let second = find_chain_head(&chain).map(|r| r.id.as_str().to_string());
        assert_eq!(first, second);
    }

    // ---- committed supersession authority overlay ----

    #[test]
    fn committed_supersession_selects_one_of_two_independent_heads() {
        let first = sealed_receipt("GATE-TEST-0001", vec![]);
        let second = sealed_receipt_with_links(
            "GATE-TEST-0002",
            vec!["supersedes:GATE-TEST-0001 (authority: ratified (nested proof))".to_string()],
        );
        let receipts = vec![first, second];
        let metadata = vec![
            committed_metadata("GATE-TEST-0001", "GATE-TEST", vec![]),
            committed_metadata(
                "GATE-TEST-0002",
                "GATE-TEST",
                vec![supersedes_link("GATE-TEST-0001 (authority: ratified (nested proof))")],
            ),
        ];
        let suppressed = reconcile_fixture("gate-test", &receipts, &metadata).expect("valid committed supersession");
        assert_eq!(suppressed, BTreeSet::from([0]));
        match resolve_chain_head_excluding(&receipts, &suppressed) {
            HeadResolution::Unique(head) => assert_eq!(head.id.as_str(), "GATE-TEST-0002"),
            HeadResolution::Broken { .. } => panic!("ratified supersession must leave one committed head"),
        }
    }

    #[test]
    fn committed_supersession_of_local_predecessor_is_safe_and_keeps_full_chain() {
        let mut chain = ReceiptChain::new(1000).expect("valid checkpoint interval");
        chain.append(sample_receipt("GATE-TEST-0001", vec![])).expect("append predecessor");
        let mut successor = sample_receipt("GATE-TEST-0002", vec![]);
        successor.links = vec!["supersedes:GATE-TEST-0001 (provenance-class only)".to_string()];
        chain.append(successor).expect("append successor");
        let receipts = chain.receipts().to_vec();
        let metadata = vec![
            committed_metadata("GATE-TEST-0001", "GATE-TEST", vec![]),
            committed_metadata(
                "GATE-TEST-0002",
                "GATE-TEST",
                vec![supersedes_link("GATE-TEST-0001 (provenance-class only)")],
            ),
        ];
        let suppressed = reconcile_fixture("gate-test", &receipts, &metadata).expect("redundant local supersession is valid");
        assert_eq!(suppressed, BTreeSet::from([0]));
        let origins = vec![PathBuf::from("a.json"), PathBuf::from("b.json")];
        let eligible = vec![true, true];
        verify_local_chain_from_head(&receipts, &origins, &BTreeMap::new(), 1, &eligible)
            .expect("suppressed predecessor remains in full-chain verification");
    }

    #[test]
    fn committed_supersession_rejects_plain_string_authority_claim() {
        let receipt = sealed_receipt_with_links("GATE-TEST-0001", vec!["supersedes:GATE-TEST-0002".to_string()]);
        let metadata = vec![committed_metadata(
            "GATE-TEST-0001",
            "GATE-TEST",
            vec![CommittedRawLink::Plain("supersedes:GATE-TEST-0002".to_string())],
        )];
        assert_eq!(
            reconcile_fixture("gate-test", &[receipt], &metadata),
            Err(CommittedSupersessionDefect::PlainReservedLink)
        );
    }

    #[test]
    fn committed_supersession_rejects_wrong_case_and_extra_members() {
        let receipt = sealed_receipt("GATE-TEST-0001", vec![]);
        let wrong_case = committed_metadata(
            "GATE-TEST-0001",
            "GATE-TEST",
            vec![CommittedRawLink::KindValue {
                kind: "Supersedes".to_string(),
                value: "GATE-TEST-0002".to_string(),
                extra_members: BTreeSet::new(),
            }],
        );
        assert_eq!(
            reconcile_fixture("gate-test", std::slice::from_ref(&receipt), &[wrong_case]),
            Err(CommittedSupersessionDefect::WrongCaseReservedKind)
        );

        let with_extra = committed_metadata(
            "GATE-TEST-0001",
            "GATE-TEST",
            vec![CommittedRawLink::KindValue {
                kind: "supersedes".to_string(),
                value: "GATE-TEST-0002".to_string(),
                extra_members: BTreeSet::from(["authority".to_string()]),
            }],
        );
        assert_eq!(
            reconcile_fixture("gate-test", &[receipt], &[with_extra]),
            Err(CommittedSupersessionDefect::ReservedLinkExtraMember)
        );
    }

    #[test]
    fn committed_supersession_rejects_missing_cross_gate_and_self_targets() {
        let source = sealed_receipt_with_links("GATE-TEST-0001", vec!["supersedes:GATE-TEST-0002".to_string()]);
        let missing = vec![committed_metadata(
            "GATE-TEST-0001",
            "GATE-TEST",
            vec![supersedes_link("GATE-TEST-0002")],
        )];
        assert_eq!(
            reconcile_fixture("gate-test", std::slice::from_ref(&source), &missing),
            Err(CommittedSupersessionDefect::MissingTarget)
        );

        let cross_gate = vec![committed_metadata(
            "GATE-TEST-0001",
            "GATE-TEST",
            vec![supersedes_link("GATE-OTHER-0001")],
        )];
        assert_eq!(
            reconcile_fixture("gate-test", std::slice::from_ref(&source), &cross_gate),
            Err(CommittedSupersessionDefect::CrossGate)
        );

        let self_target = vec![committed_metadata(
            "GATE-TEST-0001",
            "GATE-TEST",
            vec![supersedes_link("GATE-TEST-0001")],
        )];
        assert_eq!(
            reconcile_fixture("gate-test", &[source], &self_target),
            Err(CommittedSupersessionDefect::SelfSupersession)
        );
    }

    #[test]
    fn committed_supersession_rejects_duplicate_declarations_and_multiple_superseders() {
        let source = sealed_receipt_with_links(
            "GATE-TEST-0002",
            vec!["supersedes:GATE-TEST-0001".to_string(), "supersedes:GATE-TEST-0001".to_string()],
        );
        let target = sealed_receipt("GATE-TEST-0001", vec![]);
        let duplicate = vec![
            committed_metadata("GATE-TEST-0001", "GATE-TEST", vec![]),
            committed_metadata(
                "GATE-TEST-0002",
                "GATE-TEST",
                vec![supersedes_link("GATE-TEST-0001"), supersedes_link("GATE-TEST-0001")],
            ),
        ];
        assert_eq!(
            reconcile_fixture("gate-test", &[target.clone(), source], &duplicate),
            Err(CommittedSupersessionDefect::DuplicateDeclaration)
        );

        let second = sealed_receipt_with_links("GATE-TEST-0002", vec!["supersedes:GATE-TEST-0001".to_string()]);
        let third = sealed_receipt_with_links("GATE-TEST-0003", vec!["supersedes:GATE-TEST-0001".to_string()]);
        let metadata = vec![
            committed_metadata("GATE-TEST-0001", "GATE-TEST", vec![]),
            committed_metadata("GATE-TEST-0002", "GATE-TEST", vec![supersedes_link("GATE-TEST-0001")]),
            committed_metadata("GATE-TEST-0003", "GATE-TEST", vec![supersedes_link("GATE-TEST-0001")]),
        ];
        assert_eq!(
            reconcile_fixture("gate-test", &[target, second, third], &metadata),
            Err(CommittedSupersessionDefect::MultipleSuperseders)
        );
    }

    #[test]
    fn committed_supersession_rejects_cycles() {
        let first = sealed_receipt_with_links("GATE-TEST-0001", vec!["supersedes:GATE-TEST-0002".to_string()]);
        let second = sealed_receipt_with_links("GATE-TEST-0002", vec!["supersedes:GATE-TEST-0001".to_string()]);
        let metadata = vec![
            committed_metadata("GATE-TEST-0001", "GATE-TEST", vec![supersedes_link("GATE-TEST-0002")]),
            committed_metadata("GATE-TEST-0002", "GATE-TEST", vec![supersedes_link("GATE-TEST-0001")]),
        ];
        assert_eq!(
            reconcile_fixture("gate-test", &[first, second], &metadata),
            Err(CommittedSupersessionDefect::SupersessionCycle)
        );
    }

    #[test]
    fn committed_supersession_rejects_transitive_authority_from_a_suppressed_source() {
        let first = sealed_receipt_with_links("GATE-TEST-0001", vec!["supersedes:GATE-TEST-0002".to_string()]);
        let second = sealed_receipt_with_links("GATE-TEST-0002", vec!["supersedes:GATE-TEST-0003".to_string()]);
        let third = sealed_receipt("GATE-TEST-0003", vec![]);
        let metadata = vec![
            committed_metadata("GATE-TEST-0001", "GATE-TEST", vec![supersedes_link("GATE-TEST-0002")]),
            committed_metadata("GATE-TEST-0002", "GATE-TEST", vec![supersedes_link("GATE-TEST-0003")]),
            committed_metadata("GATE-TEST-0003", "GATE-TEST", vec![]),
        ];
        assert_eq!(
            reconcile_fixture("gate-test", &[first, second, third], &metadata),
            Err(CommittedSupersessionDefect::SupersederSuppressed)
        );
    }

    #[test]
    fn committed_supersession_rejects_noncanonical_directory_alias() {
        let target = sealed_receipt("GATE-TEST-0001", vec![]);
        let source = sealed_receipt_with_links("GATE-TEST-0002", vec!["supersedes:GATE-TEST-0001".to_string()]);
        let metadata = vec![
            committed_metadata("GATE-TEST-0001", "GATE-TEST", vec![]),
            committed_metadata("GATE-TEST-0002", "GATE-TEST", vec![supersedes_link("GATE-TEST-0001")]),
        ];
        assert_eq!(
            reconcile_fixture("GaTe-TeSt", &[target, source], &metadata),
            Err(CommittedSupersessionDefect::DirectoryGateMismatch)
        );
    }

    #[test]
    fn committed_supersession_rejects_invalid_predecessor_beneath_suppressed_target() {
        let mut predecessor = sealed_receipt("GATE-TEST-0001", vec![]);
        let predecessor_hash = predecessor.hash_self.clone().expect("sealed predecessor hash");
        predecessor.action.push_str("-tampered-after-seal");

        let mut target = sample_receipt("GATE-TEST-0002", vec![]);
        target.hash_prev = Some(predecessor_hash);
        target.hash_self = Some(target.compute_hash_self().expect("seal target over predecessor"));
        let source = sealed_receipt_with_links("GATE-TEST-0003", vec!["supersedes:GATE-TEST-0002".to_string()]);
        let metadata = vec![
            committed_metadata("GATE-TEST-0001", "GATE-TEST", vec![]),
            committed_metadata("GATE-TEST-0002", "GATE-TEST", vec![]),
            committed_metadata("GATE-TEST-0003", "GATE-TEST", vec![supersedes_link("GATE-TEST-0002")]),
        ];
        assert_eq!(
            reconcile_fixture("gate-test", &[predecessor, target, source], &metadata),
            Err(CommittedSupersessionDefect::TargetHashInvalid)
        );
    }

    #[test]
    fn committed_supersession_rejects_non_head_source() {
        let mut chain = ReceiptChain::new(1000).expect("valid checkpoint interval");
        let mut predecessor = sample_receipt("GATE-TEST-0001", vec![]);
        predecessor.links = vec!["supersedes:GATE-TEST-0003".to_string()];
        chain.append(predecessor).expect("append superseding predecessor");
        chain.append(sample_receipt("GATE-TEST-0002", vec![])).expect("append current head");
        let mut receipts = chain.receipts().to_vec();
        receipts.push(sealed_receipt("GATE-TEST-0003", vec![]));
        let metadata = vec![
            committed_metadata("GATE-TEST-0001", "GATE-TEST", vec![supersedes_link("GATE-TEST-0003")]),
            committed_metadata("GATE-TEST-0002", "GATE-TEST", vec![]),
            committed_metadata("GATE-TEST-0003", "GATE-TEST", vec![]),
        ];
        assert_eq!(
            reconcile_fixture("gate-test", &receipts, &metadata),
            Err(CommittedSupersessionDefect::SupersederNotHead)
        );
    }

    #[test]
    fn committed_supersession_rejects_invalid_source_and_target_hashes() {
        let target = sealed_receipt("GATE-TEST-0001", vec![]);
        let mut source = sealed_receipt_with_links("GATE-TEST-0002", vec!["supersedes:GATE-TEST-0001".to_string()]);
        let metadata = vec![
            committed_metadata("GATE-TEST-0001", "GATE-TEST", vec![]),
            committed_metadata("GATE-TEST-0002", "GATE-TEST", vec![supersedes_link("GATE-TEST-0001")]),
        ];
        source.hash_self = Some("deadbeef".repeat(8));
        assert_eq!(
            reconcile_fixture("gate-test", &[target.clone(), source], &metadata),
            Err(CommittedSupersessionDefect::SupersederHashInvalid)
        );

        let mut bad_target = target;
        bad_target.hash_self = Some("cafebabe".repeat(8));
        let source = sealed_receipt_with_links("GATE-TEST-0002", vec!["supersedes:GATE-TEST-0001".to_string()]);
        assert_eq!(
            reconcile_fixture("gate-test", &[bad_target, source], &metadata),
            Err(CommittedSupersessionDefect::TargetHashInvalid)
        );
    }

    #[test]
    fn committed_supersession_parser_accepts_nested_annotation_and_rejects_malformed_forms() {
        assert!(parse_supersedes_value("GATE-LL-9-0001 (authority: proof (nested))").is_some());
        assert!(parse_supersedes_value("GATE-LL-9-0001").is_some());
        assert!(parse_supersedes_value("GATE-LL-9-001").is_none());
        assert!(parse_supersedes_value("GATE-ll-9-0001").is_none());
        assert!(parse_supersedes_value("GATE-LL-9-0001 (unclosed").is_none());
        assert!(parse_supersedes_value("GATE-LL-9-0001 (padded )").is_none());
        assert!(parse_supersedes_value("GATE-LL-9-0001 (line\nbreak)").is_none());
        let too_deep = format!("GATE-LL-9-0001 {}x{}", "(".repeat(17), ")".repeat(17));
        assert!(parse_supersedes_value(&too_deep).is_none());
    }

    #[test]
    fn committed_object_link_array_round_trips_through_parser_and_reconciliation() {
        let target = sealed_receipt("GATE-TEST-0001", vec![]);
        let mut source = sealed_receipt_with_links(
            "GATE-TEST-0002",
            vec!["supersedes:GATE-TEST-0001 (authority: exact (nested))".to_string()],
        );
        let source_metadata = committed_metadata(
            "GATE-TEST-0002",
            "GATE-TEST",
            vec![supersedes_link("GATE-TEST-0001 (authority: exact (nested))")],
        );
        let mut target_value = serde_json::to_value(&target).expect("serialize target value");
        target_value
            .as_object_mut()
            .expect("target object")
            .insert("gate".to_string(), serde_json::json!("GATE-TEST"));
        let source_bytes = raw_bind_fixture_source(&mut source, &source_metadata);
        let source_value = serde_json::from_slice::<serde_json::Value>(&source_bytes)
            .expect("parse raw-bound source value");
        let text = serde_json::to_string(&vec![target_value, source_value]).expect("serialize object-link array");
        let parsed = parse_committed_receipt_file(&text).expect("parse committed object-link array");
        let (receipts, metadata): (Vec<_>, Vec<_>) = parsed.into_iter().unzip();
        let origin = PathBuf::from("gate/chain.json");
        let origins = vec![origin.clone(); receipts.len()];
        let file_bytes = BTreeMap::from([(origin, text.into_bytes())]);
        let suppressed = reconcile_committed_supersessions(
            "gate-test",
            &receipts,
            &metadata,
            &origins,
            &file_bytes,
        )
        .expect("raw-bound object-link bytes reconcile");
        assert_eq!(suppressed, BTreeSet::from([0]));
    }

    #[test]
    fn committed_supersession_rejects_plain_to_typed_object_hash_collision() {
        let target = sealed_receipt("GATE-TEST-0001", vec![]);
        let source = sealed_receipt_with_links(
            "GATE-TEST-0002",
            vec!["supersedes:GATE-TEST-0001".to_string()],
        );
        let mut target_value = serde_json::to_value(&target).expect("serialize target value");
        target_value
            .as_object_mut()
            .expect("target object")
            .insert("gate".to_string(), serde_json::json!("GATE-TEST"));
        let mut source_value = serde_json::to_value(&source).expect("serialize source value");
        let source_object = source_value.as_object_mut().expect("source object");
        source_object.insert("gate".to_string(), serde_json::json!("GATE-TEST"));
        source_object.insert(
            "links".to_string(),
            serde_json::json!([{"kind":"supersedes","value":"GATE-TEST-0001"}]),
        );
        let text = serde_json::to_string(&vec![target_value, source_value])
            .expect("serialize representation-swapped array");
        let parsed = parse_committed_receipt_file(&text).expect("parse representation-swapped array");
        let (receipts, metadata): (Vec<_>, Vec<_>) = parsed.into_iter().unzip();
        let origin = PathBuf::from("gate/collision.json");
        let origins = vec![origin.clone(); receipts.len()];
        let file_bytes = BTreeMap::from([(origin, text.into_bytes())]);
        assert_eq!(
            reconcile_committed_supersessions("gate-test", &receipts, &metadata, &origins, &file_bytes),
            Err(CommittedSupersessionDefect::SupersederHashInvalid)
        );
    }

    #[test]
    fn committed_metadata_parser_rejects_duplicate_top_level_members() {
        let duplicate_gate = r#"{
            "schema":"lattice.receipt.v1",
            "id":"GATE-TEST-0001",
            "ts":"2026-07-13T00:00:00Z",
            "actor":"test",
            "action":"test",
            "permission_class":"read",
            "verdict":"pass",
            "evidence":[],
            "gate":"GATE-TEST",
            "gate":"GATE-TEST"
        }"#;
        assert!(parse_committed_receipt_file(duplicate_gate).is_err());

        let duplicate_links = r#"{
            "schema":"lattice.receipt.v1",
            "id":"GATE-TEST-0001",
            "ts":"2026-07-13T00:00:00Z",
            "actor":"test",
            "action":"test",
            "permission_class":"read",
            "verdict":"pass",
            "evidence":[],
            "links":[],
            "links":[]
        }"#;
        assert!(parse_committed_receipt_file(duplicate_links).is_err());
    }

    #[test]
    fn committed_raw_link_parser_rejects_duplicate_members() {
        let document = r#"{
            "id":"GATE-TEST-0001",
            "gate":"GATE-TEST",
            "links":[{"kind":"supersedes","kind":"other","value":"GATE-TEST-0002"}]
        }"#;
        assert!(serde_json::from_str::<CommittedReceiptMetadata>(document).is_err());
    }

    #[test]
    fn unrelated_committed_links_remain_inert() {
        let first = sealed_receipt("GATE-TEST-0001", vec![]);
        let second = sealed_receipt("GATE-TEST-0002", vec![]);
        let metadata = vec![
            committed_metadata("GATE-TEST-0001", "GATE-TEST", vec![]),
            committed_metadata(
                "GATE-TEST-0002",
                "GATE-TEST",
                vec![CommittedRawLink::KindValue {
                    kind: "design".to_string(),
                    value: "supersedes:GATE-TEST-0001".to_string(),
                    extra_members: BTreeSet::from(["note".to_string()]),
                }],
            ),
        ];
        assert!(reconcile_fixture("gate-test", &[first, second], &metadata)
            .expect("unrelated links are inert")
            .is_empty());
    }

    // ---- resolve_chain_head / HeadResolution ----

    #[test]
    fn resolve_chain_head_unique_head_reports_unique() {
        let chain = build_linked_chain("rch-unique", vec![vec![], vec![]]);
        match resolve_chain_head(&chain) {
            HeadResolution::Unique(head) => assert_eq!(head.id, chain[1].id),
            HeadResolution::Broken { .. } => panic!("a two-link chain has exactly one head"),
        }
    }

    #[test]
    fn resolve_chain_head_fork_reports_broken_with_both_candidates() {
        let mut a = sample_receipt("rch-fork-a", vec![]);
        let mut b = sample_receipt("rch-fork-b", vec![]);
        a.hash_self = Some("a".repeat(64));
        b.hash_self = Some("b".repeat(64));
        a.hash_prev = Some("shared".repeat(8));
        b.hash_prev = Some("shared".repeat(8));
        match resolve_chain_head(&[a.clone(), b.clone()]) {
            HeadResolution::Broken { candidates } => {
                assert_eq!(candidates.len(), 2);
                let ids: Vec<_> = candidates.iter().map(|r| r.id.as_str()).collect();
                assert!(ids.contains(&a.id.as_str()));
                assert!(ids.contains(&b.id.as_str()));
            }
            HeadResolution::Unique(_) => panic!("two receipts sharing one predecessor must be Broken"),
        }
    }

    #[test]
    fn resolve_chain_head_cycle_reports_broken_with_zero_candidates() {
        let mut a = sample_receipt("rch-cycle-a", vec![]);
        let mut b = sample_receipt("rch-cycle-b", vec![]);
        a.hash_self = Some("a".repeat(64));
        b.hash_self = Some("b".repeat(64));
        a.hash_prev = Some("b".repeat(64));
        b.hash_prev = Some("a".repeat(64));
        match resolve_chain_head(&[a, b]) {
            HeadResolution::Broken { candidates } => assert!(candidates.is_empty(), "a two-cycle has ZERO head candidates"),
            HeadResolution::Unique(_) => panic!("a two-cycle must be Broken"),
        }
    }

    #[test]
    fn resolve_chain_head_empty_input_is_broken_zero_candidates() {
        match resolve_chain_head(&[]) {
            HeadResolution::Broken { candidates } => assert!(candidates.is_empty()),
            HeadResolution::Unique(_) => panic!("empty input cannot have a unique head"),
        }
    }

    // ---- chain_fork_normalized_name / chain_fork_content_digest / chain_fork_anchor ----

    #[test]
    fn chain_fork_normalized_name_embeds_the_marker_and_candidate_count() {
        assert_eq!(chain_fork_normalized_name("gate-ll-9", 2), "gate-ll-9::chain-fork::2");
        assert_eq!(chain_fork_normalized_name("gate-ll-seal", 0), "gate-ll-seal::chain-fork::0");
    }

    #[test]
    fn chain_fork_normalized_name_contains_the_literal_marker_constant() {
        assert!(chain_fork_normalized_name("gate-x", 3).contains(CHAIN_FORK_MARKER));
    }

    #[test]
    fn chain_fork_normalized_name_never_collides_with_the_plain_gate_name() {
        assert_ne!(chain_fork_normalized_name("gate-x", 2), "gate-x", "a broken-chain name must never equal a healthy head's plain gate name");
    }

    #[test]
    fn chain_fork_normalized_name_differs_by_candidate_count() {
        assert_ne!(chain_fork_normalized_name("gate-x", 0), chain_fork_normalized_name("gate-x", 2));
    }

    #[test]
    fn chain_fork_normalized_name_deterministic() {
        assert_eq!(chain_fork_normalized_name("gate-x", 2), chain_fork_normalized_name("gate-x", 2));
    }

    #[test]
    fn chain_fork_content_digest_is_32_bytes() {
        let a = sample_receipt("cfd-a", vec![]);
        assert_eq!(chain_fork_content_digest(&[&a]).len(), 32);
    }

    #[test]
    fn chain_fork_content_digest_order_independent() {
        let mut a = sample_receipt("cfd-order-a", vec![]);
        let mut b = sample_receipt("cfd-order-b", vec![]);
        a.hash_self = Some("a".repeat(64));
        b.hash_self = Some("b".repeat(64));
        assert_eq!(chain_fork_content_digest(&[&a, &b]), chain_fork_content_digest(&[&b, &a]), "candidate order must never affect the digest (sorted internally)");
    }

    #[test]
    fn chain_fork_content_digest_differs_for_different_candidate_sets() {
        let mut a = sample_receipt("cfd-diff-a", vec![]);
        let mut b = sample_receipt("cfd-diff-b", vec![]);
        let mut c = sample_receipt("cfd-diff-c", vec![]);
        a.hash_self = Some("a".repeat(64));
        b.hash_self = Some("b".repeat(64));
        c.hash_self = Some("c".repeat(64));
        assert_ne!(chain_fork_content_digest(&[&a, &b]), chain_fork_content_digest(&[&a, &c]));
    }

    #[test]
    fn chain_fork_content_digest_empty_candidates_is_stable_and_distinct_from_unsealed_head_digest() {
        let empty_digest = chain_fork_content_digest(&[]);
        let unsealed_head_digest = blake3_len_framed(&[b""]);
        assert_ne!(empty_digest, unsealed_head_digest, "a cycle's zero-candidate digest must not collide with a healthy unsealed-head digest");
    }

    #[test]
    fn chain_fork_anchor_kind_stays_receipt_chain_head_with_literal_gate_name() {
        let (root, _repo, cap) = seeded_repo("cfa-kind");
        let a = sample_receipt("cfa-a", vec![]);
        let b = sample_receipt("cfa-b", vec![]);
        let anchor = chain_fork_anchor(&cap, &root.join("gates/receipts/gate-x"), "gate-x", &[&a, &b]);
        match anchor.locator().kind.clone() {
            AnchorKind::ReceiptChainHead { gate } => assert_eq!(gate, "gate-x"),
            other => panic!("expected ReceiptChainHead, got {other:?}"),
        }
        cleanup(&root);
    }

    #[test]
    fn chain_fork_anchor_confidence_is_exact() {
        let (root, _repo, cap) = seeded_repo("cfa-confidence");
        let a = sample_receipt("cfa-conf-a", vec![]);
        let anchor = chain_fork_anchor(&cap, &root.join("gates/receipts/gate-x"), "gate-x", &[&a]);
        assert_eq!(anchor.confidence(), Confidence::Exact);
        cleanup(&root);
    }

    #[test]
    fn chain_fork_anchor_provenance_is_receipt_chain() {
        let (root, _repo, cap) = seeded_repo("cfa-provenance");
        let a = sample_receipt("cfa-prov-a", vec![]);
        let anchor = chain_fork_anchor(&cap, &root.join("gates/receipts/gate-x"), "gate-x", &[&a]);
        assert_eq!(anchor.provenance(), Provenance::ReceiptChain);
        cleanup(&root);
    }

    #[test]
    fn chain_fork_anchor_id_never_collides_with_a_healthy_head_at_the_same_gate() {
        let (root, _repo, cap) = seeded_repo("cfa-no-collision");
        let mut fork_a = sample_receipt("cfa-fork-a", vec![]);
        let mut fork_b = sample_receipt("cfa-fork-b", vec![]);
        fork_a.hash_self = Some("a".repeat(64));
        fork_b.hash_self = Some("b".repeat(64));
        let gate_dir = root.join("gates/receipts/gate-shared");
        let healthy_locator = Locator {
            surface: Surface::Versioned(VersionedSurface::Receipt),
            module_path: "gates/receipts/gate-shared".to_string(),
            normalized_name: "gate-shared".to_string(),
            kind: AnchorKind::ReceiptChainHead { gate: "gate-shared".to_string() },
        };
        let healthy_id = healthy_locator.anchor_id();
        let broken_anchor = chain_fork_anchor(&cap, &gate_dir, "gate-shared", &[&fork_a, &fork_b]);
        assert_ne!(broken_anchor.id(), healthy_id, "a broken-chain anchor id must never collide with the healthy-head id at the same gate/commit");
        cleanup(&root);
    }

    #[test]
    fn chain_fork_anchor_as_of_matches_capability_head() {
        let (root, repo, cap) = seeded_repo("cfa-as-of");
        let a = sample_receipt("cfa-asof-a", vec![]);
        let anchor = chain_fork_anchor(&cap, &root.join("gates/receipts/gate-x"), "gate-x", &[&a]);
        assert_eq!(anchor.as_of(), repo.head());
        cleanup(&root);
    }

    #[test]
    fn chain_fork_anchor_source_span_is_none() {
        let (root, _repo, cap) = seeded_repo("cfa-span");
        let a = sample_receipt("cfa-span-a", vec![]);
        let anchor = chain_fork_anchor(&cap, &root.join("gates/receipts/gate-x"), "gate-x", &[&a]);
        assert!(anchor.source_span().is_none());
        cleanup(&root);
    }

    #[test]
    fn chain_fork_anchor_derivation_path_is_the_gate_directory() {
        let (root, _repo, cap) = seeded_repo("cfa-derivation");
        let a = sample_receipt("cfa-deriv-a", vec![]);
        let gate_dir = root.join("gates/receipts/gate-x");
        let anchor = chain_fork_anchor(&cap, &gate_dir, "gate-x", &[&a]);
        assert_eq!(anchor.derivation_path(), gate_dir.display().to_string());
        cleanup(&root);
    }

    // ======================================================================
    // A5: H4 hardening — `sha256`/`sha256_hex`, `is_plausible_sha256_hex`,
    //     `recover_unsealed_receipt_bytes`, `verify_receipt_hash_self`,
    //     `verify_local_chain_from_head` (all pure, no IO except where a
    //     scratch `file_bytes` map stands in for one).
    // ======================================================================

    /// Builds the exact byte-shape [`recover_unsealed_receipt_bytes`]
    /// recovers (2-space-indented JSON, `hash_self` as the strict last
    /// key, one trailing newline) for a minimal single-field-set receipt
    /// document, hashing it with this module's OWN [`sha256_hex`] so the
    /// embedded `hash_self` is REAL and verifiable — mirrors
    /// `scripts/fable_chain.py`'s real minting recipe at test scale.
    fn mint_method_a_receipt_json(id: &str, evidence_value: &str, hash_prev: Option<&str>) -> String {
        let hash_prev_json = hash_prev.map_or_else(String::new, |p| format!(",\n  \"hash_prev\": \"{p}\""));
        let unsealed = format!(
            "{{\n  \"schema\": \"fable.receipt.v1\",\n  \"id\": \"{id}\",\n  \"ts\": \"2026-07-11T00:00:00Z\",\n  \
             \"actor\": \"test\",\n  \"action\": \"test.action\",\n  \"permission_class\": \"read\",\n  \
             \"verdict\": \"pass\",\n  \"evidence\": [\n    {{\n      \"kind\": \"note\",\n      \"value\": \"{evidence_value}\"\n    }}\n  \
             ]{hash_prev_json}\n}}"
        );
        let hash_self = sha256_hex(unsealed.as_bytes());
        let body = unsealed.strip_suffix("\n}").unwrap_or(unsealed.as_str());
        format!("{body},\n  \"hash_self\": \"{hash_self}\"\n}}\n")
    }

    // ---- sha256 / sha256_hex (FIPS 180-4 known-answer vectors) ----

    #[test]
    fn sha256_hex_matches_the_nist_known_answer_vector_for_the_empty_string() {
        assert_eq!(sha256_hex(b""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    }

    #[test]
    fn sha256_hex_matches_the_nist_known_answer_vector_for_abc() {
        assert_eq!(sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[test]
    fn sha256_hex_matches_the_nist_two_block_known_answer_vector() {
        let msg = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        assert_eq!(sha256_hex(msg), "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    }

    #[test]
    fn sha256_hex_matches_the_nist_million_a_known_answer_vector() {
        let msg = "a".repeat(1_000_000);
        assert_eq!(sha256_hex(msg.as_bytes()), "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
    }

    #[test]
    fn sha256_hex_is_lowercase_and_64_chars() {
        let digest = sha256_hex(b"any input at all");
        assert_eq!(digest.len(), 64);
        assert!(digest.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
    }

    #[test]
    fn sha256_hex_is_deterministic() {
        assert_eq!(sha256_hex(b"deterministic"), sha256_hex(b"deterministic"));
    }

    #[test]
    fn sha256_hex_differs_for_different_input() {
        assert_ne!(sha256_hex(b"input a"), sha256_hex(b"input b"));
    }

    #[test]
    fn sha256_hex_handles_a_multi_block_message_correctly_via_the_real_receipt_fixture() {
        // A real-shaped, real-length receipt document (well over one 64-byte
        // SHA-256 block once padded) round-trips through the exact recovery
        // + hash path this module's production code uses.
        let json = mint_method_a_receipt_json("multiblock-1", "a long evidence value chosen only to push this receipt's serialized JSON well past one 64-byte SHA-256 block, exercising the multi-block compression loop", None);
        let hash_self = json.rsplit("\"hash_self\": \"").next().and_then(|s| s.split('"').next()).expect("embedded hash_self");
        let unsealed = recover_unsealed_receipt_bytes(&json, hash_self).expect("recovers");
        assert_eq!(sha256_hex(&unsealed), hash_self);
    }

    // ---- is_plausible_sha256_hex ----

    #[test]
    fn is_plausible_sha256_hex_accepts_a_real_64_char_lowercase_hex_digest() {
        assert!(is_plausible_sha256_hex(&sha256_hex(b"anything")));
    }

    #[test]
    fn is_plausible_sha256_hex_accepts_uppercase_hex() {
        assert!(is_plausible_sha256_hex(&"A".repeat(64)));
    }

    #[test]
    fn is_plausible_sha256_hex_rejects_too_short() {
        assert!(!is_plausible_sha256_hex(&"a".repeat(63)));
    }

    #[test]
    fn is_plausible_sha256_hex_rejects_too_long() {
        assert!(!is_plausible_sha256_hex(&"a".repeat(65)));
    }

    #[test]
    fn is_plausible_sha256_hex_rejects_non_hex_characters() {
        assert!(!is_plausible_sha256_hex(&format!("{}g", "a".repeat(63))));
    }

    #[test]
    fn is_plausible_sha256_hex_rejects_empty_string() {
        assert!(!is_plausible_sha256_hex(""));
    }

    // ---- recover_unsealed_receipt_bytes (Method A textual surgery) ----

    #[test]
    fn recover_unsealed_receipt_bytes_recovers_the_real_minted_shape() {
        let json = mint_method_a_receipt_json("recover-1", "admit", None);
        let hash_self = json.rsplit("\"hash_self\": \"").next().and_then(|s| s.split('"').next()).expect("embedded hash_self");
        let unsealed = recover_unsealed_receipt_bytes(&json, hash_self).expect("recovers cleanly");
        assert_eq!(sha256_hex(&unsealed), hash_self, "the recovered bytes must hash to the declared hash_self");
        assert!(!String::from_utf8_lossy(&unsealed).contains("hash_self"), "the recovered bytes must never themselves contain hash_self");
    }

    #[test]
    fn recover_unsealed_receipt_bytes_none_for_a_hash_self_value_that_does_not_appear_as_the_trailing_key() {
        let json = mint_method_a_receipt_json("recover-mismatch", "admit", None);
        assert!(recover_unsealed_receipt_bytes(&json, &"f".repeat(64)).is_none());
    }

    #[test]
    fn recover_unsealed_receipt_bytes_none_for_compact_single_line_json() {
        let compact = r#"{"schema":"fable.receipt.v1","hash_self":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#;
        assert!(recover_unsealed_receipt_bytes(compact, &"a".repeat(64)).is_none());
    }

    #[test]
    fn recover_unsealed_receipt_bytes_none_when_hash_self_is_not_the_last_key() {
        let text = "{\n  \"hash_self\": \"aaaa\",\n  \"schema\": \"fable.receipt.v1\"\n}\n";
        assert!(recover_unsealed_receipt_bytes(text, "aaaa").is_none());
    }

    #[test]
    fn recover_unsealed_receipt_bytes_none_for_empty_text() {
        assert!(recover_unsealed_receipt_bytes("", &"a".repeat(64)).is_none());
    }

    #[test]
    fn recover_unsealed_receipt_bytes_tolerates_a_missing_trailing_newline() {
        let json = mint_method_a_receipt_json("recover-no-nl", "admit", None);
        let trimmed = json.trim_end_matches('\n');
        let hash_self = json.rsplit("\"hash_self\": \"").next().and_then(|s| s.split('"').next()).expect("embedded hash_self");
        let unsealed = recover_unsealed_receipt_bytes(trimmed, hash_self).expect("recovers without a trailing file newline too");
        assert_eq!(sha256_hex(&unsealed), hash_self);
    }

    // ---- verify_receipt_hash_self (Method B, Method C, then Method A) ----

    #[test]
    fn verify_receipt_hash_self_rejects_a_missing_hash_self() {
        let receipt = sample_receipt("vrhs-missing", vec![]);
        assert!(receipt.hash_self.is_none());
        let file_bytes = BTreeMap::new();
        let origin = Path::new("gates/receipts/gate-x/r.json");
        assert_eq!(
            verify_receipt_hash_self(&receipt, origin, &file_bytes, true),
            Err(HashVerificationDefect::Missing)
        );
    }

    #[test]
    fn verify_receipt_hash_self_rejects_a_malformed_hash_self() {
        let mut receipt = sample_receipt("vrhs-malformed", vec![]);
        receipt.hash_self = Some("not-hex-and-wrong-length".to_string());
        let file_bytes = BTreeMap::new();
        let origin = Path::new("gates/receipts/gate-x/r.json");
        assert_eq!(
            verify_receipt_hash_self(&receipt, origin, &file_bytes, true),
            Err(HashVerificationDefect::Malformed)
        );
    }

    #[test]
    fn verify_receipt_hash_self_accepts_a_method_b_sealed_receipt_with_no_file_bytes_at_all() {
        // Method B hashes the parsed VALUE, never file bytes -- an empty
        // `file_bytes` map must never matter for a receipt sealed via a
        // real `ReceiptChain::append` call.
        let sealed = sealed_receipt("vrhs-method-b", vec![Evidence::new("note", "admit")]);
        let file_bytes: BTreeMap<PathBuf, Vec<u8>> = BTreeMap::new();
        let origin = Path::new("gates/receipts/gate-x/r.json");
        assert_eq!(verify_receipt_hash_self(&sealed, origin, &file_bytes, true), Ok(()));
    }

    #[test]
    fn verify_receipt_hash_self_accepts_a_method_a_real_shaped_receipt() {
        let json = mint_method_a_receipt_json("vrhs-method-a", "admit", None);
        let mut receipts = parse_receipt_file(&json).expect("parses");
        let receipt = receipts.remove(0);
        let origin = PathBuf::from("gates/receipts/gate-x/r.json");
        let mut file_bytes = BTreeMap::new();
        file_bytes.insert(origin.clone(), json.into_bytes());
        assert_eq!(verify_receipt_hash_self(&receipt, &origin, &file_bytes, true), Ok(()));
    }

    #[test]
    fn authority_hash_rejects_normalized_method_b_without_raw_binding() {
        let receipt = sealed_receipt_with_links(
            "GATE-TEST-0002",
            vec!["supersedes:GATE-TEST-0001".to_string()],
        );
        assert_eq!(
            verify_authority_receipt_hash_self(
                &receipt,
                Path::new("gates/receipts/gate-test/source.json"),
                &BTreeMap::new(),
                true,
            ),
            Err(HashVerificationDefect::OriginBytesUnavailable)
        );
    }

    #[test]
    fn authority_hash_accepts_exact_typed_object_and_rejects_ambiguity_and_tampering() {
        let metadata = committed_metadata(
            "GATE-TEST-0002",
            "GATE-TEST",
            vec![supersedes_link("GATE-TEST-0001")],
        );
        let mut receipt = sealed_receipt_with_links(
            "GATE-TEST-0002",
            vec!["supersedes:GATE-TEST-0001".to_string()],
        );
        let bytes = raw_bind_fixture_source(&mut receipt, &metadata);
        let hash_self = receipt.hash_self.as_deref().expect("raw-bound hash");
        assert!(verify_order_preserving_compact_hash(&receipt, &bytes, hash_self));

        let mut duplicate_documents = Vec::new();
        duplicate_documents.push(b'[');
        duplicate_documents.extend_from_slice(&bytes);
        duplicate_documents.push(b',');
        duplicate_documents.extend_from_slice(&bytes);
        duplicate_documents.push(b']');
        assert!(!verify_order_preserving_compact_hash(
            &receipt,
            &duplicate_documents,
            hash_self
        ));

        let text = String::from_utf8(bytes).expect("raw-bound utf8");
        let duplicate_member = text.replacen(
            r#""kind":"supersedes""#,
            r#""kind":"supersedes","kind":"supersedes""#,
            1,
        );
        assert!(!verify_order_preserving_compact_hash(
            &receipt,
            duplicate_member.as_bytes(),
            hash_self
        ));
        let reordered = text.replacen(
            r#"{"kind":"supersedes","value":"GATE-TEST-0001"}"#,
            r#"{"value":"GATE-TEST-0001","kind":"supersedes"}"#,
            1,
        );
        assert!(!verify_order_preserving_compact_hash(
            &receipt,
            reordered.as_bytes(),
            hash_self
        ));
        let forged = text.replacen(hash_self, &"a".repeat(64), 1);
        assert!(!verify_order_preserving_compact_hash(
            &receipt,
            forged.as_bytes(),
            hash_self
        ));
        assert_eq!(
            serde_json::to_string(&serde_json::json!({"z":1,"a":2})).expect("serialize ordinary value"),
            r#"{"a":2,"z":1}"#,
            "the local ordered parser must not alter global serde_json map ordering"
        );
    }

    #[test]
    fn verify_receipt_hash_self_accepts_ordered_compact_extension_receipts_in_a_chain_array() {
        let origin = real_workspace_root().join("gates/receipts/spike/spike-chain.json");
        let bytes = std::fs::read(&origin).expect("read real spike chain");
        let text = std::str::from_utf8(&bytes).expect("spike chain utf8");
        let receipts = parse_receipt_file(text).expect("parse real extension chain");
        assert_eq!(receipts.len(), 4);
        let file_bytes = BTreeMap::from([(origin.clone(), bytes)]);
        for receipt in &receipts {
            assert_eq!(
                verify_receipt_hash_self(receipt, &origin, &file_bytes, false),
                Ok(()),
                "ordered compact Method C must verify {} without dropping spike extensions",
                receipt.id.as_str()
            );
        }
    }

    #[test]
    fn verify_receipt_hash_self_rejects_a_tampered_hash_self() {
        let json = mint_method_a_receipt_json("vrhs-tampered", "admit", None);
        let real_hash = json.rsplit("\"hash_self\": \"").next().and_then(|s| s.split('"').next()).expect("embedded hash_self").to_string();
        let forged_hash = sha256_hex(b"a completely different payload");
        // Tamper the FILE bytes too (not just the in-memory struct): the
        // forged digest now sits exactly where a real one would, but was
        // never actually recomputed from the surrounding content.
        let tampered_json = json.replace(&real_hash, &forged_hash);
        let mut receipts = parse_receipt_file(&tampered_json).expect("parses");
        let receipt = receipts.remove(0);
        assert_eq!(receipt.hash_self.as_deref(), Some(forged_hash.as_str()), "sanity: the parsed receipt must carry the forged digest");
        let origin = PathBuf::from("gates/receipts/gate-x/r.json");
        let mut file_bytes = BTreeMap::new();
        file_bytes.insert(origin.clone(), tampered_json.into_bytes());
        assert_eq!(
            verify_receipt_hash_self(&receipt, &origin, &file_bytes, true),
            Err(HashVerificationDefect::Mismatch)
        );
    }

    #[test]
    fn verify_receipt_hash_self_rejects_a_multi_receipt_origin_when_method_b_does_not_match() {
        let json = mint_method_a_receipt_json("vrhs-multi", "admit", None);
        let mut receipts = parse_receipt_file(&json).expect("parses");
        let receipt = receipts.remove(0);
        let origin = PathBuf::from("gates/receipts/gate-x/chain.json");
        let mut file_bytes = BTreeMap::new();
        file_bytes.insert(origin.clone(), json.into_bytes());
        assert_eq!(
            verify_receipt_hash_self(&receipt, &origin, &file_bytes, false),
            Err(HashVerificationDefect::MultiReceiptOrigin)
        );
    }

    #[test]
    fn verify_receipt_hash_self_reports_canonical_form_mismatch_for_an_unrecoverable_shape() {
        let compact = format!(
            r#"{{"schema":"fable.receipt.v1","id":"x","ts":"2026-07-11T00:00:00Z","actor":"a","action":"b","permission_class":"read","verdict":"pass","evidence":[],"hash_self":"{}"}}"#,
            "b".repeat(64)
        );
        let mut receipts = parse_receipt_file(&compact).expect("parses");
        let receipt = receipts.remove(0);
        let origin = PathBuf::from("gates/receipts/gate-x/r.json");
        let mut file_bytes = BTreeMap::new();
        file_bytes.insert(origin.clone(), compact.into_bytes());
        assert_eq!(
            verify_receipt_hash_self(&receipt, &origin, &file_bytes, true),
            Err(HashVerificationDefect::CanonicalFormMismatch)
        );
    }

    #[test]
    fn verify_receipt_hash_self_reports_origin_bytes_unavailable_when_the_map_lacks_the_origin() {
        let mut receipt = sample_receipt("vrhs-no-origin", vec![]);
        receipt.hash_self = Some("a".repeat(64));
        let file_bytes: BTreeMap<PathBuf, Vec<u8>> = BTreeMap::new();
        let origin = Path::new("gates/receipts/gate-x/r.json");
        assert_eq!(
            verify_receipt_hash_self(&receipt, origin, &file_bytes, true),
            Err(HashVerificationDefect::OriginBytesUnavailable)
        );
    }

    // ---- verify_local_chain_from_head ----

    #[test]
    fn verify_local_chain_from_head_accepts_a_single_method_b_sealed_receipt() {
        let receipts = vec![sealed_receipt("vlcfh-solo", vec![])];
        let origins = vec![PathBuf::from("gates/receipts/gate-x/r.json")];
        let file_bytes: BTreeMap<PathBuf, Vec<u8>> = BTreeMap::new();
        assert_eq!(verify_local_chain_from_head(&receipts, &origins, &file_bytes, 0, &vec![true; receipts.len()]), Ok(()));
    }

    #[test]
    fn verify_local_chain_from_head_rejects_an_unsealed_solo_receipt() {
        let receipts = vec![sample_receipt("vlcfh-unsealed", vec![])];
        let origins = vec![PathBuf::from("gates/receipts/gate-x/r.json")];
        let file_bytes: BTreeMap<PathBuf, Vec<u8>> = BTreeMap::new();
        assert_eq!(
            verify_local_chain_from_head(&receipts, &origins, &file_bytes, 0, &vec![true; receipts.len()]),
            Err(HashVerificationDefect::Missing)
        );
    }

    #[test]
    fn verify_local_chain_from_head_verifies_every_local_predecessor_not_just_the_head() {
        let chain = build_linked_chain("vlcfh-chain", vec![vec![], vec![], vec![]]);
        let origins = vec![
            PathBuf::from("gates/receipts/gate-x/a.json"),
            PathBuf::from("gates/receipts/gate-x/b.json"),
            PathBuf::from("gates/receipts/gate-x/c.json"),
        ];
        let file_bytes: BTreeMap<PathBuf, Vec<u8>> = BTreeMap::new();
        assert_eq!(verify_local_chain_from_head(&chain, &origins, &file_bytes, 2, &vec![true; chain.len()]), Ok(()));
    }

    #[test]
    fn verify_local_chain_from_head_refuses_the_head_when_a_local_predecessor_is_unverifiable() {
        // The head itself verifies (real Method-B hash_self), but its
        // LOCAL predecessor's hash_self is a hand-typed, non-recomputing
        // placeholder -- H4's "verify the hash_prev linkage where a
        // predecessor exists" must still refuse the whole chain.
        let mut predecessor = sample_receipt("vlcfh-bad-pred", vec![]);
        predecessor.hash_self = Some("d".repeat(64));
        let mut head = sample_receipt("vlcfh-head-over-bad-pred", vec![]);
        head.hash_prev = predecessor.hash_self.clone();
        head.hash_self = Some(head.compute_hash_self().expect("computable"));
        // head's own Method-B hash is computed over a struct whose
        // hash_prev is already set, so it verifies fine on its own --
        // only the predecessor is bad.
        let receipts = vec![predecessor, head];
        let origins = vec![
            PathBuf::from("gates/receipts/gate-x/a.json"),
            PathBuf::from("gates/receipts/gate-x/b.json"),
        ];
        // The predecessor's origin file exists but its real content has
        // nothing to do with its declared (fake) hash_self -- neither
        // Method B (a real recompute of DIFFERENT content) nor Method A
        // (the file does not even end in the expected shape) can verify
        // it.
        let mut file_bytes: BTreeMap<PathBuf, Vec<u8>> = BTreeMap::new();
        file_bytes.insert(PathBuf::from("gates/receipts/gate-x/a.json"), b"{}".to_vec());
        assert_eq!(
            verify_local_chain_from_head(&receipts, &origins, &file_bytes, 1, &vec![true; receipts.len()]),
            Err(HashVerificationDefect::CanonicalFormMismatch)
        );
    }

    #[test]
    fn verify_local_chain_from_head_stops_cleanly_at_an_external_predecessor() {
        // The real gate-ll-4 shape: `hash_prev` names a predecessor that
        // lives in an entirely different gate directory, never present in
        // this local set -- the walk must stop there successfully, never
        // erroring on an absent local owner.
        let mut receipt = sample_receipt("vlcfh-external", vec![]);
        // Set hash_prev BEFORE sealing (never mutate a post-seal receipt's
        // hash_prev out from under its own hash_self -- that would just
        // re-invent H4's own tamper case).
        receipt.hash_prev = Some("external-predecessor-hash".repeat(2));
        receipt.hash_self = Some(receipt.compute_hash_self().expect("computable"));
        let receipts = vec![receipt];
        let origins = vec![PathBuf::from("gates/receipts/gate-x/r.json")];
        let file_bytes: BTreeMap<PathBuf, Vec<u8>> = BTreeMap::new();
        assert_eq!(verify_local_chain_from_head(&receipts, &origins, &file_bytes, 0, &vec![true; receipts.len()]), Ok(()));
    }

    #[test]
    fn verify_local_chain_from_head_is_a_pure_function_same_input_same_output() {
        let chain = build_linked_chain("vlcfh-pure", vec![vec![], vec![]]);
        let origins = vec![
            PathBuf::from("gates/receipts/gate-x/a.json"),
            PathBuf::from("gates/receipts/gate-x/b.json"),
        ];
        let file_bytes: BTreeMap<PathBuf, Vec<u8>> = BTreeMap::new();
        let first = verify_local_chain_from_head(&chain, &origins, &file_bytes, 1, &vec![true; chain.len()]);
        let second = verify_local_chain_from_head(&chain, &origins, &file_bytes, 1, &vec![true; chain.len()]);
        assert_eq!(first, second);
    }

    // ---- real-repo empirical ground truth (H4) ----

    #[test]
    fn real_repo_every_hash_self_bearing_receipt_recomputes_or_is_disclosed() {
        // Empirical validation over the ACTUAL committed corpus (cheap:
        // small JSON files only, no CodeExtractor pass -- unlike this
        // module's `#[ignore]`d full-graph tests, this one always runs).
        // Every real, hash_self-bearing `gates/receipts/**/*.json` document
        // must recompute under Method A or Method B; anything else is a
        // real, disclosed finding this test surfaces loudly rather than
        // silently accepting.
        let root = real_workspace_root().join("gates/receipts");
        let mut checked = 0_usize;
        let mut mismatches: Vec<String> = Vec::new();
        let walker = walk_json_files(&root);
        for path in walker {
            let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
            let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else { continue };
            let serde_json::Value::Object(map) = &value else { continue };
            let Some(hash_self) = map.get("hash_self").and_then(serde_json::Value::as_str) else { continue };
            if !is_plausible_sha256_hex(hash_self) {
                continue;
            }
            checked += 1;
            let verifies_via_alphabetical_form = LatticeReceipt::from_json(&text).is_ok_and(|r| r.compute_hash_self().as_deref() == Ok(hash_self));
            let verifies_via_on_disk_recipe = recover_unsealed_receipt_bytes(&text, hash_self).is_some_and(|bytes| sha256_hex(&bytes) == hash_self);
            if !verifies_via_alphabetical_form && !verifies_via_on_disk_recipe {
                mismatches.push(path.display().to_string());
            }
        }
        assert!(checked > 0, "the real gates/receipts/ tree must contain at least one hash_self-bearing receipt");
        assert!(
            mismatches.is_empty(),
            "H4 empirical finding: {} of {checked} real hash_self-bearing receipts do not recompute under \
             either method: {mismatches:?}",
            mismatches.len()
        );
    }

    /// Recursively lists every `*.json` file under `root` (best-effort:
    /// an unreadable directory yields no further entries rather than
    /// panicking, since this helper only ever backs one empirical, best
    /// -effort ground-truth test).
    fn walk_json_files(root: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let Ok(entries) = std::fs::read_dir(root) else { return out };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                out.extend(walk_json_files(&path));
            } else if path.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("json")) {
                out.push(path);
            }
        }
        out
    }

    // ---- is_json_file ----

    #[test]
    fn is_json_file_true_for_dot_json_suffix() {
        assert!(is_json_file(std::ffi::OsStr::new("chain.json")));
    }

    #[test]
    fn is_json_file_false_for_non_json_suffix() {
        assert!(!is_json_file(std::ffi::OsStr::new("STATUS.md")));
    }

    #[test]
    fn is_json_file_false_for_a_bare_directory_name() {
        assert!(!is_json_file(std::ffi::OsStr::new("gate-ll-6")));
    }

    // ---- parse_receipt_file ----

    #[test]
    fn parse_receipt_file_parses_chain_array() {
        let chain = build_linked_chain("prf-array", vec![vec![], vec![]]);
        let json = ll_core::to_chain_json(&chain).expect("serialize chain");
        let parsed = parse_receipt_file(&json).expect("parses as a chain array");
        assert_eq!(parsed.len(), 2);
    }

    #[test]
    fn parse_receipt_file_parses_single_object() {
        let receipt = sample_receipt("prf-single", vec![]);
        let json = receipt.to_json().expect("serialize receipt");
        let parsed = parse_receipt_file(&json).expect("parses as a single object");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].id, receipt.id);
    }

    #[test]
    fn parse_receipt_file_rejects_malformed_json() {
        assert!(parse_receipt_file("{ not json").is_err());
    }

    #[test]
    fn parse_receipt_file_rejects_a_genuinely_unknown_schema() {
        let bad = r#"{"schema":"some.other.v1","id":"x","ts":"2026-07-11T00:00:00Z","actor":"a","action":"b","permission_class":"read","verdict":"pass","evidence":[]}"#;
        assert!(parse_receipt_file(bad).is_err());
    }

    #[test]
    fn parse_receipt_file_accepts_the_real_on_disk_fable_receipt_v1_schema() {
        let good = r#"{"schema":"fable.receipt.v1","id":"x","ts":"2026-07-11T00:00:00Z","actor":"a","action":"b","permission_class":"read","verdict":"pass","evidence":[]}"#;
        let parsed = parse_receipt_file(good).expect("a well-formed fable.receipt.v1 document must parse");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].schema, FABLE_RECEIPT_SCHEMA);
    }

    #[test]
    fn parse_receipt_file_accepts_a_fable_receipt_v1_chain_array() {
        let good = r#"[
            {"schema":"fable.receipt.v1","id":"x-1","ts":"2026-07-11T00:00:00Z","actor":"a","action":"b","permission_class":"read","verdict":"pass","evidence":[]},
            {"schema":"fable.receipt.v1","id":"x-2","ts":"2026-07-11T00:01:00Z","actor":"a","action":"b","permission_class":"read","verdict":"pass","evidence":[]}
        ]"#;
        let parsed = parse_receipt_file(good).expect("a well-formed fable.receipt.v1 chain array must parse");
        assert_eq!(parsed.len(), 2);
    }

    #[test]
    fn parse_receipt_file_accepts_a_fable_receipt_v1_document_with_a_blank_actor() {
        let ok = r#"{"schema":"fable.receipt.v1","id":"x","ts":"2026-07-11T00:00:00Z","actor":"   ","action":"b","permission_class":"read","verdict":"pass","evidence":[]}"#;
        assert!(parse_receipt_file(ok).is_ok());
    }

    #[test]
    fn parse_receipt_file_accepts_a_fable_receipt_v1_document_with_a_blank_evidence_value() {
        let ok = r#"{"schema":"fable.receipt.v1","id":"x","ts":"2026-07-11T00:00:00Z","actor":"a","action":"b","permission_class":"read","verdict":"pass","evidence":[{"kind":"diff","value":""}]}"#;
        let parsed = parse_receipt_file(ok).expect("a blank (but present) evidence value must not be rejected");
        assert_eq!(parsed[0].evidence[0].value, "");
    }

    #[test]
    fn parse_receipt_file_accepts_a_fable_receipt_v1_document_with_a_non_rfc3339_timestamp() {
        let ok = r#"{"schema":"fable.receipt.v1","id":"x","ts":"not-a-timestamp","actor":"a","action":"b","permission_class":"read","verdict":"pass","evidence":[]}"#;
        assert!(parse_receipt_file(ok).is_ok());
    }

    #[test]
    fn parse_receipt_file_still_rejects_a_missing_required_field() {
        let bad = r#"{"schema":"fable.receipt.v1","id":"x","ts":"2026-07-11T00:00:00Z","actor":"a","permission_class":"read","verdict":"pass","evidence":[]}"#;
        assert!(parse_receipt_file(bad).is_err(), "a receipt missing 'action' must still fail to parse");
    }

    #[test]
    fn parse_receipt_file_still_rejects_an_invalid_permission_class_enum_value() {
        let bad = r#"{"schema":"fable.receipt.v1","id":"x","ts":"2026-07-11T00:00:00Z","actor":"a","action":"b","permission_class":"not_a_class","verdict":"pass","evidence":[]}"#;
        assert!(parse_receipt_file(bad).is_err());
    }

    #[test]
    fn is_accepted_schema_accepts_the_lattice_schema() {
        assert!(is_accepted_schema(ll_core::LATTICE_RECEIPT_SCHEMA));
    }

    #[test]
    fn is_accepted_schema_accepts_the_fable_schema() {
        assert!(is_accepted_schema(FABLE_RECEIPT_SCHEMA));
    }

    #[test]
    fn is_accepted_schema_rejects_an_unrelated_schema() {
        assert!(!is_accepted_schema("some.other.v1"));
    }

    #[test]
    fn is_accepted_schema_rejects_an_empty_schema() {
        assert!(!is_accepted_schema(""));
    }

    #[test]
    fn fable_receipt_schema_constant_is_stable_string() {
        assert_eq!(FABLE_RECEIPT_SCHEMA, "fable.receipt.v1");
    }

    // ---- lenient `links` fallback ----

    #[test]
    fn parse_receipt_file_lenient_fallback_accepts_object_shaped_links() {
        let good = r#"{"schema":"fable.receipt.v1","id":"x","ts":"2026-07-11T00:00:00Z","actor":"a","action":"b","permission_class":"read","verdict":"pass","evidence":[],
            "links":[{"kind":"design","value":"DESIGN_P4.md"},{"kind":"ledger","value":"state/campaign-ledger.md"}]}"#;
        let parsed = parse_receipt_file(good).expect("object-shaped links must parse via the lenient fallback");
        assert_eq!(parsed[0].links, vec!["design:DESIGN_P4.md".to_string(), "ledger:state/campaign-ledger.md".to_string()]);
    }

    #[test]
    fn parse_receipt_file_lenient_fallback_accepts_plain_string_links() {
        let receipt = LatticeReceipt::new(
            ReceiptId::new("string-links-1").expect("valid id"),
            "2026-07-11T00:00:00Z",
            "test-actor",
            "test.action",
            PermissionClass::Read,
            Verdict::Pass,
            vec![],
        )
        .expect("valid receipt")
        .with_links(vec!["design:DESIGN_X.md".to_string(), "ledger".to_string()]);
        let lattice_json = receipt.to_json().expect("serialize");
        let fable_json = lattice_json.replace(ll_core::LATTICE_RECEIPT_SCHEMA, FABLE_RECEIPT_SCHEMA);
        let parsed = parse_receipt_file(&fable_json).expect("plain-string links must parse via the lenient fallback");
        assert_eq!(parsed[0].schema, FABLE_RECEIPT_SCHEMA);
        assert_eq!(parsed[0].links, vec!["design:DESIGN_X.md".to_string(), "ledger".to_string()]);
    }

    #[test]
    fn parse_receipt_file_lenient_fallback_accepts_a_mix_of_plain_and_object_links_in_one_document() {
        let good = r#"{"schema":"fable.receipt.v1","id":"x","ts":"2026-07-11T00:00:00Z","actor":"a","action":"b","permission_class":"read","verdict":"pass","evidence":[],
            "links":["bare-ref",{"kind":"design","value":"DESIGN_P4.md"}]}"#;
        let parsed = parse_receipt_file(good).expect("a mixed links array must parse");
        assert_eq!(parsed[0].links, vec!["bare-ref".to_string(), "design:DESIGN_P4.md".to_string()]);
    }

    #[test]
    fn parse_receipt_file_lenient_fallback_absent_links_is_empty_vec() {
        let good = r#"{"schema":"fable.receipt.v1","id":"x","ts":"2026-07-11T00:00:00Z","actor":"a","action":"b","permission_class":"read","verdict":"pass","evidence":[]}"#;
        let parsed = parse_receipt_file(good).expect("a receipt with no links key must still parse");
        assert!(parsed[0].links.is_empty());
    }

    #[test]
    fn parse_receipt_file_accepts_the_real_on_disk_gate_ll_4_receipt() {
        let path = real_workspace_root().join("gates/receipts/gate-ll-4/GATE-LL-4-0001-pass.json");
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        let parsed = parse_receipt_file(&text).unwrap_or_else(|e| panic!("gate-ll-4's real receipt must parse: {e}"));
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].schema, FABLE_RECEIPT_SCHEMA);
        assert!(parsed[0].links.contains(&"design:DESIGN_P4.md".to_string()), "found: {:?}", parsed[0].links);
    }

    #[test]
    fn parse_receipt_file_accepts_the_real_on_disk_gate_ll_6_receipt() {
        let path = real_workspace_root().join("gates/receipts/gate-ll-6/GATE-LL-6-0001-pass.json");
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        let parsed = parse_receipt_file(&text).unwrap_or_else(|e| panic!("gate-ll-6's real receipt must parse: {e}"));
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].schema, FABLE_RECEIPT_SCHEMA);
        assert!(parsed[0].links.contains(&"design:DESIGN_P7.md".to_string()), "found: {:?}", parsed[0].links);
    }

    // ---- looks_like_a_receipt_document ----

    #[test]
    fn looks_like_a_receipt_document_true_for_a_well_formed_single_object() {
        let text = r#"{"schema":"fable.receipt.v1","id":"x"}"#;
        assert!(looks_like_a_receipt_document(text));
    }

    #[test]
    fn looks_like_a_receipt_document_true_for_an_array_where_every_element_has_schema() {
        let text = r#"[{"schema":"fable.receipt.v1"},{"schema":"lattice.receipt.v1"}]"#;
        assert!(looks_like_a_receipt_document(text));
    }

    #[test]
    fn looks_like_a_receipt_document_false_for_an_array_missing_schema_on_one_element() {
        let text = r#"[{"schema":"fable.receipt.v1"},{"id":"no-schema-here"}]"#;
        assert!(!looks_like_a_receipt_document(text));
    }

    #[test]
    fn looks_like_a_receipt_document_false_for_plain_text_under_a_json_name() {
        let text = "GATE-RB-01: GREEN\nGATE-RB-02: GREEN\n";
        assert!(!looks_like_a_receipt_document(text));
    }

    #[test]
    fn looks_like_a_receipt_document_false_for_well_formed_json_with_no_schema_key() {
        let text = r#"{"pane_states":{},"captured_at":"2026-07-06T12:00:00Z"}"#;
        assert!(!looks_like_a_receipt_document(text));
    }

    #[test]
    fn looks_like_a_receipt_document_false_for_an_empty_array() {
        assert!(!looks_like_a_receipt_document("[]"));
    }

    #[test]
    fn looks_like_a_receipt_document_true_regardless_of_schema_value_validity() {
        let text = r#"{"schema":"some.other.v1"}"#;
        assert!(looks_like_a_receipt_document(text));
    }

    // ---- word_boundary_contains / is_word_char ----

    #[test]
    fn word_boundary_contains_exact_match_in_isolation() {
        assert!(word_boundary_contains("admit", "admit"));
    }

    #[test]
    fn word_boundary_contains_match_surrounded_by_punctuation() {
        assert!(word_boundary_contains("resolves via store.admit() call", "admit"));
    }

    #[test]
    fn word_boundary_contains_match_at_string_start() {
        assert!(word_boundary_contains("admit resolves authority", "admit"));
    }

    #[test]
    fn word_boundary_contains_match_at_string_end() {
        assert!(word_boundary_contains("authority resolves via admit", "admit"));
    }

    #[test]
    fn word_boundary_contains_rejects_a_longer_word_containing_the_needle() {
        assert!(!word_boundary_contains("admitted the change", "admit"));
    }

    #[test]
    fn word_boundary_contains_rejects_a_prefix_extension() {
        assert!(!word_boundary_contains("we readmit the capsule", "admit"));
    }

    #[test]
    fn word_boundary_contains_qualified_tail_matches_across_double_colon() {
        assert!(word_boundary_contains("attests store::admit directly", "store::admit"));
    }

    #[test]
    fn word_boundary_contains_hyphenated_needle_matches_across_internal_hyphen() {
        assert!(word_boundary_contains("workspace member ll-memory sealed", "ll-memory"));
    }

    #[test]
    fn word_boundary_contains_hyphenated_needle_at_string_boundaries() {
        assert!(word_boundary_contains("ll-memory", "ll-memory"));
    }

    #[test]
    fn word_boundary_contains_empty_needle_never_matches() {
        assert!(!word_boundary_contains("anything at all", ""));
    }

    #[test]
    fn word_boundary_contains_empty_haystack_never_matches() {
        assert!(!word_boundary_contains("", "admit"));
    }

    #[test]
    fn word_boundary_contains_needle_absent_entirely() {
        assert!(!word_boundary_contains("nothing relevant here", "admit"));
    }

    #[test]
    fn word_boundary_contains_finds_a_later_valid_occurrence_after_an_earlier_invalid_one() {
        assert!(word_boundary_contains("we readmit, then later call admit() directly", "admit"));
    }

    #[test]
    fn word_boundary_contains_is_case_sensitive() {
        assert!(!word_boundary_contains("ADMIT resolves authority", "admit"));
    }

    #[test]
    fn word_boundary_contains_multiple_occurrences_all_valid_still_true() {
        assert!(word_boundary_contains("admit, then admit again", "admit"));
    }

    // ---- bare_item_name / file_stem_of ----

    #[test]
    fn bare_item_name_non_nested_is_unchanged() {
        assert_eq!(bare_item_name("admit"), "admit");
    }

    #[test]
    fn bare_item_name_nested_returns_the_final_segment() {
        assert_eq!(bare_item_name("inner::deep::admit"), "admit");
    }

    #[test]
    fn bare_item_name_single_level_nested() {
        assert_eq!(bare_item_name("inner::admit"), "admit");
    }

    #[test]
    fn file_stem_of_typical_source_path() {
        assert_eq!(file_stem_of("crates/ll-memory/src/store.rs"), "store");
    }

    #[test]
    fn file_stem_of_path_with_no_extension_uses_the_last_component() {
        assert_eq!(file_stem_of("crates/ll-memory/src/store"), "store");
    }

    #[test]
    fn file_stem_of_empty_path_is_empty() {
        assert_eq!(file_stem_of(""), "");
    }

    // ======================================================================
    // A2: `check_chain_integrity` (L2#2 closure -- ownership/multiplicity,
    //     never cryptographic recomputation; see the module doc's own
    //     "Why an ownership/multiplicity check" section).
    // ======================================================================

    #[test]
    fn check_chain_integrity_empty_input_passes() {
        assert_eq!(check_chain_integrity(&[]), Ok(()));
    }

    #[test]
    fn check_chain_integrity_single_unsealed_receipt_passes() {
        let a = sample_receipt("cci-single", vec![]);
        assert_eq!(check_chain_integrity(&[a]), Ok(()));
    }

    #[test]
    fn check_chain_integrity_two_receipts_distinct_ids_and_hashes_passes() {
        let mut a = sample_receipt("cci-a", vec![]);
        let mut b = sample_receipt("cci-b", vec![]);
        a.hash_self = Some("a".repeat(64));
        b.hash_self = Some("b".repeat(64));
        assert_eq!(check_chain_integrity(&[a, b]), Ok(()));
    }

    #[test]
    fn check_chain_integrity_duplicate_id_is_rejected() {
        let a = sample_receipt("cci-dup", vec![]);
        let mut b = sample_receipt("cci-dup", vec![]);
        b.hash_self = Some("b".repeat(64));
        assert_eq!(check_chain_integrity(&[a, b]), Err(ChainIntegrityDefect::DuplicateId));
    }

    #[test]
    fn check_chain_integrity_duplicate_hash_self_is_rejected() {
        let mut a = sample_receipt("cci-dh-a", vec![]);
        let mut b = sample_receipt("cci-dh-b", vec![]);
        a.hash_self = Some("shared".repeat(11));
        b.hash_self = Some("shared".repeat(11));
        assert_eq!(check_chain_integrity(&[a, b]), Err(ChainIntegrityDefect::DuplicateHash));
    }

    #[test]
    fn check_chain_integrity_linked_chain_with_one_successor_each_passes() {
        let chain = build_linked_chain("cci-linked", vec![vec![], vec![], vec![]]);
        assert_eq!(check_chain_integrity(&chain), Ok(()));
    }

    #[test]
    fn check_chain_integrity_a_receipt_referencing_an_external_predecessor_passes() {
        // The real gate-ll-4 shape: hash_prev names a predecessor that
        // lives in an entirely different gate directory, never present in
        // this local set at all -- never a defect on its own.
        let mut a = sample_receipt("cci-ext", vec![]);
        a.hash_prev = Some("external-predecessor-hash".repeat(2));
        a.hash_self = Some("a".repeat(64));
        assert_eq!(check_chain_integrity(&[a]), Ok(()));
    }

    #[test]
    fn check_chain_integrity_real_branching_predecessor_is_rejected() {
        // A genuine branch (no forgery needed): TWO receipts both declare
        // hash_prev equal to the SAME local receipt's hash_self.
        let mut root = sample_receipt("cci-branch-root", vec![]);
        root.hash_self = Some("root".repeat(16));
        let mut left = sample_receipt("cci-branch-left", vec![]);
        left.hash_prev = root.hash_self.clone();
        left.hash_self = Some("left".repeat(16));
        let mut right = sample_receipt("cci-branch-right", vec![]);
        right.hash_prev = root.hash_self.clone();
        right.hash_self = Some("right".repeat(16));
        assert_eq!(check_chain_integrity(&[root, left, right]), Err(ChainIntegrityDefect::Branching));
    }

    #[test]
    fn check_chain_integrity_genuine_external_shared_predecessor_fork_passes_integrity() {
        // gate-ll-9/gate-ll-seal's real shape: A and B share an EXTERNAL
        // hash_prev (never a local receipt's hash_self) -- this passes
        // integrity cleanly; the ambiguity is caught by
        // `resolve_chain_head`'s own topology check afterward, not here.
        let mut a = sample_receipt("cci-shared-a", vec![]);
        let mut b = sample_receipt("cci-shared-b", vec![]);
        a.hash_self = Some("a".repeat(64));
        b.hash_self = Some("b".repeat(64));
        a.hash_prev = Some("shared-external".repeat(4));
        b.hash_prev = Some("shared-external".repeat(4));
        assert_eq!(check_chain_integrity(&[a.clone(), b.clone()]), Ok(()));
        assert!(matches!(resolve_chain_head(&[a, b]), HeadResolution::Broken { candidates } if candidates.len() == 2));
    }

    #[test]
    fn check_chain_integrity_reproduces_the_forged_hash_collision_attack() {
        // state/ultramap/sho-p0-lens2-forgery.md finding 2's exact
        // "silent-fork" payload: A/B are a genuine fork off external
        // predecessor P; C legitimately succeeds A but its OWN hash_self
        // is FORGED to the literal string P, the same value A/B's
        // hash_prev already uses. The naive "flat referenced-as-prev SET"
        // check (this module's `resolve_chain_head` alone, pre-fix) would
        // have resolved this to a falsely-healthy single head (B). This
        // function's ownership/multiplicity check must reject it as
        // Branching BEFORE topology resolution ever runs.
        let p = "p".repeat(64);
        let mut a = sample_receipt("cci-forge-a", vec![]);
        let mut b = sample_receipt("cci-forge-b", vec![]);
        let mut c = sample_receipt("cci-forge-c", vec![]);
        a.hash_prev = Some(p.clone());
        a.hash_self = Some("aa".repeat(32));
        b.hash_prev = Some(p.clone());
        b.hash_self = Some("bb".repeat(32));
        c.hash_prev = a.hash_self.clone();
        c.hash_self = Some(p); // FORGED: collides with A/B's hash_prev.
        assert_eq!(check_chain_integrity(&[a, b, c]), Err(ChainIntegrityDefect::Branching));
    }

    #[test]
    fn check_chain_integrity_order_of_receipts_does_not_change_the_verdict() {
        let p = "p".repeat(64);
        let mut a = sample_receipt("cci-order-a", vec![]);
        let mut b = sample_receipt("cci-order-b", vec![]);
        let mut c = sample_receipt("cci-order-c", vec![]);
        a.hash_prev = Some(p.clone());
        a.hash_self = Some("aa".repeat(32));
        b.hash_prev = Some(p.clone());
        b.hash_self = Some("bb".repeat(32));
        c.hash_prev = a.hash_self.clone();
        c.hash_self = Some(p);
        assert_eq!(check_chain_integrity(&[c.clone(), a.clone(), b.clone()]), Err(ChainIntegrityDefect::Branching));
        assert_eq!(check_chain_integrity(&[b, c, a]), Err(ChainIntegrityDefect::Branching));
    }

    // ---- chain_integrity_violation_normalized_name / _content_digest / _anchor ----

    #[test]
    fn chain_integrity_violation_normalized_name_embeds_marker_and_reason() {
        let name = chain_integrity_violation_normalized_name("gate-x", ChainIntegrityDefect::Branching);
        assert_eq!(name, "gate-x::chain-integrity::branching");
        assert!(name.contains(CHAIN_INTEGRITY_MARKER));
    }

    #[test]
    fn chain_integrity_violation_normalized_name_differs_by_reason() {
        let a = chain_integrity_violation_normalized_name("gate-x", ChainIntegrityDefect::DuplicateId);
        let b = chain_integrity_violation_normalized_name("gate-x", ChainIntegrityDefect::DuplicateHash);
        let c = chain_integrity_violation_normalized_name("gate-x", ChainIntegrityDefect::Branching);
        assert_ne!(a, b);
        assert_ne!(b, c);
        assert_ne!(a, c);
    }

    #[test]
    fn chain_integrity_violation_normalized_name_never_collides_with_plain_gate_name_or_chain_fork_marker() {
        let name = chain_integrity_violation_normalized_name("gate-x", ChainIntegrityDefect::DuplicateId);
        assert_ne!(name, "gate-x");
        assert_ne!(name, chain_fork_normalized_name("gate-x", 0));
        assert_ne!(name, chain_fork_normalized_name("gate-x", 2));
    }

    #[test]
    fn chain_integrity_violation_content_digest_is_32_bytes() {
        let a = sample_receipt("civ-digest", vec![]);
        assert_eq!(chain_integrity_violation_content_digest(&[a], ChainIntegrityDefect::DuplicateId).len(), 32);
    }

    #[test]
    fn chain_integrity_violation_content_digest_order_independent() {
        let a = sample_receipt("civ-order-a", vec![]);
        let b = sample_receipt("civ-order-b", vec![]);
        assert_eq!(
            chain_integrity_violation_content_digest(&[a.clone(), b.clone()], ChainIntegrityDefect::Branching),
            chain_integrity_violation_content_digest(&[b, a], ChainIntegrityDefect::Branching),
        );
    }

    #[test]
    fn chain_integrity_violation_content_digest_differs_by_reason() {
        let a = sample_receipt("civ-reason", vec![]);
        assert_ne!(
            chain_integrity_violation_content_digest(std::slice::from_ref(&a), ChainIntegrityDefect::DuplicateId),
            chain_integrity_violation_content_digest(&[a], ChainIntegrityDefect::Branching),
        );
    }

    #[test]
    fn chain_integrity_violation_content_digest_differs_by_receipt_set() {
        let a = sample_receipt("civ-set-a", vec![]);
        let b = sample_receipt("civ-set-b", vec![]);
        assert_ne!(
            chain_integrity_violation_content_digest(std::slice::from_ref(&a), ChainIntegrityDefect::DuplicateId),
            chain_integrity_violation_content_digest(&[a, b], ChainIntegrityDefect::DuplicateId),
        );
    }

    #[test]
    fn chain_integrity_violation_anchor_kind_stays_receipt_chain_head() {
        let (root, _repo, cap) = seeded_repo("civ-anchor-kind");
        let a = sample_receipt("civ-anchor-a", vec![]);
        let anchor = chain_integrity_violation_anchor(&cap, &root.join("gates/receipts/gate-x"), "gate-x", &[a], ChainIntegrityDefect::DuplicateId);
        match anchor.locator().kind.clone() {
            AnchorKind::ReceiptChainHead { gate } => assert_eq!(gate, "gate-x"),
            other => panic!("expected ReceiptChainHead, got {other:?}"),
        }
        cleanup(&root);
    }

    #[test]
    fn chain_integrity_violation_anchor_confidence_is_exact() {
        let (root, _repo, cap) = seeded_repo("civ-anchor-confidence");
        let a = sample_receipt("civ-conf-a", vec![]);
        let anchor = chain_integrity_violation_anchor(&cap, &root.join("gates/receipts/gate-x"), "gate-x", &[a], ChainIntegrityDefect::Branching);
        assert_eq!(anchor.confidence(), Confidence::Exact);
        cleanup(&root);
    }

    #[test]
    fn chain_integrity_violation_anchor_provenance_is_receipt_chain() {
        let (root, _repo, cap) = seeded_repo("civ-anchor-provenance");
        let a = sample_receipt("civ-prov-a", vec![]);
        let anchor = chain_integrity_violation_anchor(&cap, &root.join("gates/receipts/gate-x"), "gate-x", &[a], ChainIntegrityDefect::DuplicateHash);
        assert_eq!(anchor.provenance(), Provenance::ReceiptChain);
        cleanup(&root);
    }

    #[test]
    fn chain_integrity_violation_anchor_id_never_collides_with_a_healthy_head() {
        let (root, _repo, cap) = seeded_repo("civ-anchor-no-collision");
        let a = sample_receipt("civ-coll-a", vec![]);
        let gate_dir = root.join("gates/receipts/gate-shared");
        let healthy_locator = Locator {
            surface: Surface::Versioned(VersionedSurface::Receipt),
            module_path: "gates/receipts/gate-shared".to_string(),
            normalized_name: "gate-shared".to_string(),
            kind: AnchorKind::ReceiptChainHead { gate: "gate-shared".to_string() },
        };
        let healthy_id = healthy_locator.anchor_id();
        let violation_anchor = chain_integrity_violation_anchor(&cap, &gate_dir, "gate-shared", &[a], ChainIntegrityDefect::DuplicateId);
        assert_ne!(violation_anchor.id(), healthy_id);
        cleanup(&root);
    }

    // ======================================================================
    // A3: `attestation_corpus` (L2#1/L4#3 closure -- Pass-only, head-only,
    //     bounded).
    // ======================================================================

    #[test]
    fn attestation_corpus_pass_verdict_includes_evidence_values() {
        let receipt = sample_receipt("ac-pass", vec![Evidence::new("note", "mentions admit")]);
        assert_eq!(attestation_corpus(&receipt), vec!["mentions admit"]);
    }

    #[test]
    fn attestation_corpus_fail_verdict_is_empty() {
        let receipt = LatticeReceipt::new(
            ReceiptId::new("ac-fail").expect("valid id"),
            "2026-07-11T00:00:00Z",
            "a",
            "b",
            PermissionClass::Read,
            Verdict::Fail,
            vec![Evidence::new("note", "mentions admit")],
        )
        .expect("valid receipt");
        assert!(attestation_corpus(&receipt).is_empty());
    }

    #[test]
    fn attestation_corpus_partial_verdict_is_empty() {
        let receipt = LatticeReceipt::new(
            ReceiptId::new("ac-partial").expect("valid id"),
            "2026-07-11T00:00:00Z",
            "a",
            "b",
            PermissionClass::Read,
            Verdict::Partial,
            vec![Evidence::new("note", "mentions admit")],
        )
        .expect("valid receipt");
        assert!(attestation_corpus(&receipt).is_empty());
    }

    #[test]
    fn attestation_corpus_skipped_verdict_is_empty() {
        let receipt = LatticeReceipt::new(
            ReceiptId::new("ac-skipped").expect("valid id"),
            "2026-07-11T00:00:00Z",
            "a",
            "b",
            PermissionClass::Read,
            Verdict::Skipped,
            vec![Evidence::new("note", "mentions admit")],
        )
        .expect("valid receipt");
        assert!(attestation_corpus(&receipt).is_empty());
    }

    #[test]
    fn attestation_corpus_blocked_verdict_is_empty() {
        let receipt = LatticeReceipt::new(
            ReceiptId::new("ac-blocked").expect("valid id"),
            "2026-07-11T00:00:00Z",
            "a",
            "b",
            PermissionClass::Read,
            Verdict::Blocked,
            vec![Evidence::new("note", "mentions admit")],
        )
        .expect("valid receipt");
        assert!(attestation_corpus(&receipt).is_empty());
    }

    #[test]
    fn attestation_corpus_no_evidence_is_empty() {
        let receipt = sample_receipt("ac-none", vec![]);
        assert!(attestation_corpus(&receipt).is_empty());
    }

    #[test]
    fn attestation_corpus_respects_max_evidence_entries_budget() {
        let evidence: Vec<Evidence> = (0..(MAX_ATTESTATION_EVIDENCE_ENTRIES + 5)).map(|i| Evidence::new("note", format!("entry-{i}"))).collect();
        let receipt = sample_receipt("ac-many-entries", evidence);
        assert_eq!(attestation_corpus(&receipt).len(), MAX_ATTESTATION_EVIDENCE_ENTRIES);
    }

    #[test]
    fn attestation_corpus_respects_max_corpus_bytes_budget_by_skipping_the_oversized_entry() {
        let oversized = "x".repeat(MAX_ATTESTATION_CORPUS_BYTES + 10);
        let receipt = sample_receipt("ac-oversized", vec![Evidence::new("note", oversized), Evidence::new("note", "admit")]);
        let corpus = attestation_corpus(&receipt);
        assert_eq!(corpus, vec!["admit"], "the oversized entry must be skipped entirely, never truncated");
    }

    #[test]
    fn attestation_corpus_is_a_pure_function_same_input_same_output() {
        let receipt = sample_receipt("ac-pure", vec![Evidence::new("note", "admit")]);
        assert_eq!(attestation_corpus(&receipt), attestation_corpus(&receipt));
    }

    // ======================================================================
    // A4: `extract_identifier_tokens` (L4#3 closure -- bounded tokenizer).
    // ======================================================================

    #[test]
    fn extract_identifier_tokens_empty_corpus_is_empty_set() {
        assert!(extract_identifier_tokens(&[]).is_empty());
    }

    #[test]
    fn extract_identifier_tokens_splits_on_punctuation_that_is_not_extended() {
        let tokens = extract_identifier_tokens(&["resolves via store.admit() call"]);
        assert!(tokens.contains("store"));
        assert!(tokens.contains("admit"));
        assert!(!tokens.contains("store.admit"));
    }

    #[test]
    fn extract_identifier_tokens_merges_double_colon_into_one_token() {
        let tokens = extract_identifier_tokens(&["attests store::admit directly"]);
        assert!(tokens.contains("store::admit"));
    }

    #[test]
    fn extract_identifier_tokens_merges_hyphen_into_one_token() {
        let tokens = extract_identifier_tokens(&["workspace member ll-memory sealed"]);
        assert!(tokens.contains("ll-memory"));
    }

    #[test]
    fn extract_identifier_tokens_trims_leading_and_trailing_punctuation() {
        let tokens = extract_identifier_tokens(&["(admit)"]);
        assert!(tokens.contains("admit"));
        assert!(!tokens.iter().any(|t| t.starts_with('(') || t.ends_with(')')));
    }

    #[test]
    fn extract_identifier_tokens_rejects_prefix_extension_as_a_distinct_token() {
        let tokens = extract_identifier_tokens(&["we readmit the capsule"]);
        assert!(tokens.contains("readmit"));
        assert!(!tokens.contains("admit"));
    }

    #[test]
    fn extract_identifier_tokens_multiple_documents_are_all_scanned() {
        let tokens = extract_identifier_tokens(&["first mentions admit", "second mentions release"]);
        assert!(tokens.contains("admit"));
        assert!(tokens.contains("release"));
    }

    #[test]
    fn extract_identifier_tokens_deduplicates_repeated_tokens() {
        let tokens = extract_identifier_tokens(&["admit admit admit"]);
        assert_eq!(tokens.iter().filter(|t| t.as_str() == "admit").count(), 1);
    }

    #[test]
    fn extract_identifier_tokens_respects_max_tokens_budget() {
        use std::fmt::Write as _;
        let text: String = (0..(MAX_ATTESTATION_TOKENS + 200)).fold(String::new(), |mut acc, i| {
            let _ = write!(acc, "tok{i} ");
            acc
        });
        let tokens = extract_identifier_tokens(&[text.as_str()]);
        assert!(tokens.len() <= MAX_ATTESTATION_TOKENS, "token set must be capped at {MAX_ATTESTATION_TOKENS}, got {}", tokens.len());
    }

    #[test]
    fn extract_identifier_tokens_is_deterministic() {
        let corpus = vec!["admit() resolves ALL authority from the store"];
        assert_eq!(extract_identifier_tokens(&corpus), extract_identifier_tokens(&corpus));
    }

    #[test]
    fn extract_identifier_tokens_never_produces_a_token_starting_or_ending_with_punctuation() {
        let tokens = extract_identifier_tokens(&["-admit- ::store:: fixture-pkg-"]);
        for token in &tokens {
            let first = token.chars().next().expect("token is non-empty");
            let last = token.chars().next_back().expect("token is non-empty");
            assert!(first.is_alphanumeric() || first == '_', "token '{token}' starts with punctuation");
            assert!(last.is_alphanumeric() || last == '_', "token '{token}' ends with punctuation");
        }
    }

    #[test]
    fn extract_identifier_tokens_whitespace_only_corpus_is_empty() {
        assert!(extract_identifier_tokens(&["   \n\t  "]).is_empty());
    }

    #[test]
    fn extract_identifier_tokens_every_match_still_satisfies_word_boundary_contains() {
        // The subset-safety proof this module's own doc comment claims:
        // every token this function extracts also satisfies
        // `word_boundary_contains`'s looser boundary rule against its
        // origin text.
        let text = "reads tip -> Capsule::chained -> store::admit, then ll-memory sealed";
        let tokens = extract_identifier_tokens(&[text]);
        for token in &tokens {
            assert!(word_boundary_contains(text, token), "token '{token}' must satisfy word_boundary_contains against its own source text");
        }
    }

    // ---- resolve_identifier_edge_targets (pure) ----

    #[test]
    fn resolve_identifier_edge_targets_is_a_pure_function_same_input_same_output() {
        let vocabulary = CodeVocabulary::default();
        let tokens: BTreeSet<String> = ["admit".to_string()].into_iter().collect();
        let first = resolve_identifier_edge_targets(&tokens, &vocabulary);
        let second = resolve_identifier_edge_targets(&tokens, &vocabulary);
        assert_eq!(first, second);
    }

    #[test]
    fn resolve_identifier_edge_targets_empty_vocabulary_and_empty_tokens_is_empty() {
        let vocabulary = CodeVocabulary::default();
        assert!(resolve_identifier_edge_targets(&BTreeSet::new(), &vocabulary).is_empty());
    }

    #[test]
    fn resolve_identifier_edge_targets_empty_vocabulary_with_tokens_is_empty() {
        let vocabulary = CodeVocabulary::default();
        let tokens: BTreeSet<String> = ["admit".to_string(), "store::admit".to_string()].into_iter().collect();
        assert!(resolve_identifier_edge_targets(&tokens, &vocabulary).is_empty());
    }

    // ======================================================================
    // B: `ReceiptExtractor` basics.
    // ======================================================================

    #[test]
    fn surface_reports_versioned_receipt() {
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/does-not-exist"));
        assert_eq!(extractor.surface(), Surface::Versioned(VersionedSurface::Receipt));
    }

    #[test]
    fn new_is_usable_as_a_trait_object() {
        let extractor: Box<dyn SurfaceExtractor> = Box::new(ReceiptExtractor::new(PathBuf::from("gates/does-not-exist")));
        assert_eq!(extractor.surface(), Surface::Versioned(VersionedSurface::Receipt));
    }

    // ======================================================================
    // C: `extract()` over missing/empty scenarios.
    // ======================================================================

    #[test]
    fn extract_missing_receipts_root_yields_empty_extraction_not_error() {
        let (root, repo, _cap) = seeded_repo("missing-root");
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/does-not-exist"));
        let extraction = extractor.extract(&repo).expect("a missing receipts dir must not be an error");
        assert!(extraction.anchors.is_empty());
        assert!(extraction.edges.is_empty());
        cleanup(&root);
    }

    #[test]
    fn extract_empty_receipts_root_dir_yields_empty_extraction() {
        let (root, repo, _cap) = seeded_repo("empty-root");
        std::fs::create_dir_all(root.join("gates/receipts")).expect("mkdir empty receipts root");
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("an empty receipts dir must not be an error");
        assert!(extraction.anchors.is_empty());
        cleanup(&root);
    }

    #[test]
    fn extract_gate_dir_with_only_non_json_files_yields_no_anchor() {
        let (root, repo, _cap) = seeded_repo("non-json-only");
        write_gate_file(&root.join("gates/receipts/gate-x"), "STATUS.md", "no receipts here\n");
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("extract succeeds");
        assert!(extraction.anchors.is_empty(), "a gate dir with only non-.json files must yield no anchor");
        cleanup(&root);
    }

    #[test]
    fn extract_stamps_as_of_from_capability_head() {
        let (root, repo, _cap) = seeded_repo("as-of-stamp");
        std::fs::create_dir_all(root.join("gates/receipts")).expect("mkdir");
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("extract succeeds");
        assert_eq!(&extraction.as_of, repo.head());
        cleanup(&root);
    }

    #[test]
    fn extract_inferred_is_always_empty() {
        let (root, repo, _cap) = seeded_repo("inferred-empty");
        let receipt = sample_receipt("inf-1", vec![]);
        write_gate_file(&root.join("gates/receipts/gate-x"), "r.json", &receipt.to_json().expect("serialize"));
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("extract succeeds");
        assert!(extraction.inferred.is_empty(), "the Receipt surface must never populate inferred (that is census-only)");
        cleanup(&root);
    }

    #[test]
    fn extract_is_deterministic_across_two_calls() {
        let (root, repo, _cap) = seeded_repo("determinism-two-calls");
        let receipt = sample_receipt("det-1", vec![]);
        write_gate_file(&root.join("gates/receipts/gate-x"), "r.json", &receipt.to_json().expect("serialize"));
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let first = extractor.extract(&repo).expect("first extract");
        let second = extractor.extract(&repo).expect("second extract");
        assert_eq!(first, second);
        cleanup(&root);
    }

    // ======================================================================
    // D: single-receipt gate happy path + content digest (L2#3 formula).
    // ======================================================================

    #[test]
    fn extract_single_receipt_gate_produces_one_anchor() {
        let (root, repo, _cap) = seeded_repo("single-anchor");
        let receipt = sample_receipt("single-1", vec![]);
        write_gate_file(&root.join("gates/receipts/gate-solo"), "r.json", &receipt.to_json().expect("serialize"));
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("extract succeeds");
        assert_eq!(extraction.anchors.len(), 1);
        cleanup(&root);
    }

    #[test]
    fn anchor_kind_is_receipt_chain_head_with_correct_gate_name() {
        let (root, repo, _cap) = seeded_repo("kind-gate-name");
        let receipt = sample_receipt("kind-1", vec![]);
        write_gate_file(&root.join("gates/receipts/gate-kind"), "r.json", &receipt.to_json().expect("serialize"));
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("extract succeeds");
        match extraction.anchors[0].locator().kind.clone() {
            AnchorKind::ReceiptChainHead { gate } => assert_eq!(gate, "gate-kind"),
            other => panic!("expected ReceiptChainHead, got {other:?}"),
        }
        cleanup(&root);
    }

    #[test]
    fn anchor_confidence_is_exact() {
        let (root, repo, _cap) = seeded_repo("confidence-exact");
        let receipt = sample_receipt("conf-1", vec![]);
        write_gate_file(&root.join("gates/receipts/gate-c"), "r.json", &receipt.to_json().expect("serialize"));
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("extract succeeds");
        assert_eq!(extraction.anchors[0].confidence(), Confidence::Exact);
        cleanup(&root);
    }

    #[test]
    fn anchor_provenance_is_receipt_chain() {
        let (root, repo, _cap) = seeded_repo("provenance-receipt-chain");
        let receipt = sample_receipt("prov-1", vec![]);
        write_gate_file(&root.join("gates/receipts/gate-p"), "r.json", &receipt.to_json().expect("serialize"));
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("extract succeeds");
        assert_eq!(extraction.anchors[0].provenance(), Provenance::ReceiptChain);
        cleanup(&root);
    }

    #[test]
    fn anchor_normalized_name_is_gate_name() {
        let (root, repo, _cap) = seeded_repo("normalized-name");
        let receipt = sample_receipt("norm-1", vec![]);
        write_gate_file(&root.join("gates/receipts/gate-norm"), "r.json", &receipt.to_json().expect("serialize"));
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("extract succeeds");
        assert_eq!(extraction.anchors[0].locator().normalized_name, "gate-norm");
        cleanup(&root);
    }

    #[test]
    fn anchor_id_matches_locator_anchor_id_invariant() {
        let (root, repo, _cap) = seeded_repo("id-invariant");
        let receipt = sample_receipt("inv-1", vec![]);
        write_gate_file(&root.join("gates/receipts/gate-inv"), "r.json", &receipt.to_json().expect("serialize"));
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("extract succeeds");
        let anchor = &extraction.anchors[0];
        assert_eq!(anchor.id(), anchor.locator().anchor_id());
        cleanup(&root);
    }

    #[test]
    fn anchor_source_path_is_the_gate_directory() {
        let (root, repo, _cap) = seeded_repo("source-path-gate-dir");
        let receipt = sample_receipt("rel-1", vec![]);
        write_gate_file(&root.join("gates/receipts/gate-rel"), "r.json", &receipt.to_json().expect("serialize"));
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("extract succeeds");
        assert_eq!(extraction.anchors[0].source_path(), "gates/receipts/gate-rel");
        cleanup(&root);
    }

    #[test]
    fn content_digest_is_32_bytes() {
        let (root, repo, _cap) = seeded_repo("digest-32-bytes");
        let receipt = sample_receipt("dig-1", vec![]);
        write_gate_file(&root.join("gates/receipts/gate-d"), "r.json", &receipt.to_json().expect("serialize"));
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("extract succeeds");
        assert_eq!(extraction.anchors[0].content_digest().len(), 32);
        cleanup(&root);
    }

    #[test]
    fn content_digest_differs_for_different_gates() {
        let (root, repo, _cap) = seeded_repo("digest-differs");
        let r1 = sample_receipt("digd-1", vec![]);
        let r2 = sample_receipt("digd-2", vec![Evidence::new("note", "different content")]);
        write_gate_file(&root.join("gates/receipts/gate-1"), "r.json", &r1.to_json().expect("serialize"));
        write_gate_file(&root.join("gates/receipts/gate-2"), "r.json", &r2.to_json().expect("serialize"));
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("extract succeeds");
        assert_eq!(extraction.anchors.len(), 2);
        assert_ne!(extraction.anchors[0].content_digest(), extraction.anchors[1].content_digest());
        cleanup(&root);
    }

    #[test]
    fn content_digest_matches_the_origin_files_raw_bytes_formula() {
        let (root, repo, _cap) = seeded_repo("digest-matches-formula");
        let mut receipt = sample_receipt("digf-1", vec![]);
        receipt.hash_self = Some("c".repeat(64));
        let json = receipt.to_json().expect("serialize");
        write_gate_file(&root.join("gates/receipts/gate-f"), "r.json", &json);
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("extract succeeds");
        assert_eq!(*extraction.anchors[0].content_digest(), expected_head_digest_from_bytes(json.as_bytes()));
        cleanup(&root);
    }

    #[test]
    fn unsealed_head_receipt_content_digest_still_covers_its_own_file_bytes() {
        // No "empty fallback" special case exists under the L2#3 formula:
        // the digest is always over the origin file's real bytes,
        // regardless of whether hash_self happens to be set.
        let (root, repo, _cap) = seeded_repo("unsealed-digest");
        let receipt = sample_receipt("unsealed-1", vec![]);
        assert!(receipt.hash_self.is_none());
        let json = receipt.to_json().expect("serialize");
        write_gate_file(&root.join("gates/receipts/gate-u"), "r.json", &json);
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("extract succeeds");
        assert_eq!(*extraction.anchors[0].content_digest(), expected_head_digest_from_bytes(json.as_bytes()));
        cleanup(&root);
    }

    #[test]
    fn healthy_head_anchor_derivation_path_is_the_origin_file_not_the_gate_directory() {
        let (root, repo, _cap) = seeded_repo("derivation-path-origin-file");
        let receipt = sample_receipt("dpath-1", vec![]);
        write_gate_file(&root.join("gates/receipts/gate-dp"), "receipt-name.json", &receipt.to_json().expect("serialize"));
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("extract succeeds");
        let anchor = &extraction.anchors[0];
        assert_eq!(anchor.derivation_path(), "gates/receipts/gate-dp/receipt-name.json");
        assert_ne!(anchor.derivation_path(), anchor.source_path(), "derivation_path must be the FILE, source_path the gate DIRECTORY");
        cleanup(&root);
    }

    #[test]
    fn healthy_head_anchor_derivation_span_is_none_whole_file_hashed() {
        let (root, repo, _cap) = seeded_repo("derivation-span-none");
        let receipt = sample_receipt("dspan-1", vec![]);
        write_gate_file(&root.join("gates/receipts/gate-ds"), "r.json", &receipt.to_json().expect("serialize"));
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("extract succeeds");
        assert!(extraction.anchors[0].derivation_span().is_none());
        cleanup(&root);
    }

    #[test]
    fn editing_the_head_receipts_own_file_changes_its_content_digest() {
        // The L1#1 keystone proof: re-deriving from `derivation_path` and
        // re-hashing WOULD now detect drift -- the exact contract
        // `resolve.rs` (a later fiber) needs to close the stale-Fresh gap.
        let (root, repo, _cap) = seeded_repo("digest-detects-drift");
        let receipt = sample_receipt("drift-1", vec![]);
        let path = root.join("gates/receipts/gate-drift/r.json");
        write_gate_file(&root.join("gates/receipts/gate-drift"), "r.json", &receipt.to_json().expect("serialize"));
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let before = extractor.extract(&repo).expect("extract succeeds");
        let before_digest = *before.anchors[0].content_digest();

        // Mutate the receipt's OWN file on disk (an uncommitted edit --
        // content_digest is computed fresh at every `extract()` call, not
        // cached across git commits).
        let mutated = sample_receipt("drift-1", vec![Evidence::new("note", "mutated content")]);
        std::fs::write(&path, mutated.to_json().expect("serialize mutated")).expect("mutate receipt file");

        let after = extractor.extract(&repo).expect("re-extract succeeds");
        let after_digest = *after.anchors[0].content_digest();
        assert_ne!(before_digest, after_digest, "mutating the head's own origin file must change its content_digest");
        cleanup(&root);
    }

    // ======================================================================
    // E: multi-file / multi-receipt chain aggregation + malformed chains.
    // ======================================================================

    #[test]
    fn extract_two_files_linked_chain_picks_the_later_as_head() {
        let (root, repo, _cap) = seeded_repo("two-files-linked");
        let chain = build_linked_chain("e1", vec![vec![], vec![]]);
        let gate_dir = root.join("gates/receipts/gate-e1");
        write_gate_file(&gate_dir, "a.json", &chain[0].to_json().expect("serialize r1"));
        let b_json = chain[1].to_json().expect("serialize r2");
        write_gate_file(&gate_dir, "b.json", &b_json);
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("extract succeeds");
        assert_eq!(extraction.anchors.len(), 1);
        assert_eq!(*extraction.anchors[0].content_digest(), expected_head_digest_from_bytes(b_json.as_bytes()));
        assert_eq!(extraction.anchors[0].derivation_path(), "gates/receipts/gate-e1/b.json");
        cleanup(&root);
    }

    #[test]
    fn extract_json_array_file_with_three_receipts_picks_the_latest_head() {
        let (root, repo, _cap) = seeded_repo("array-three-receipts");
        let chain = build_linked_chain("e2", vec![vec![], vec![], vec![]]);
        let json = ll_core::to_chain_json(&chain).expect("serialize chain array");
        write_gate_file(&root.join("gates/receipts/gate-e2"), "chain.json", &json);
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("extract succeeds");
        assert_eq!(extraction.anchors.len(), 1);
        assert_eq!(*extraction.anchors[0].content_digest(), expected_head_digest_from_bytes(json.as_bytes()));
        assert_eq!(extraction.anchors[0].derivation_path(), "gates/receipts/gate-e2/chain.json");
        cleanup(&root);
    }

    #[test]
    fn extract_ambiguous_gate_reports_chain_fork_never_an_error() {
        let (root, repo, _cap) = seeded_repo("ambiguous-gate");
        let a = sample_receipt("amb-a", vec![]);
        let b = sample_receipt("amb-b", vec![]);
        let gate_dir = root.join("gates/receipts/gate-ambiguous");
        write_gate_file(&gate_dir, "a.json", &a.to_json().expect("serialize a"));
        write_gate_file(&gate_dir, "b.json", &b.to_json().expect("serialize b"));
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("a forked gate must no longer abort extract()");
        assert_eq!(extraction.anchors.len(), 1);
        assert_eq!(
            extraction.anchors[0].locator().normalized_name,
            chain_fork_normalized_name("gate-ambiguous", 2),
            "two genuinely unlinked receipts (no hash_prev chaining) are BOTH head candidates -- a 2-candidate fork"
        );
        assert!(extraction.edges.is_empty(), "a broken chain must never attest anything");
        cleanup(&root);
    }

    #[test]
    fn extract_cyclic_gate_reports_chain_fork_with_zero_candidates() {
        let (root, repo, _cap) = seeded_repo("cyclic-gate");
        let mut a = sample_receipt("cyc-a", vec![]);
        let mut b = sample_receipt("cyc-b", vec![]);
        a.hash_self = Some("a".repeat(64));
        b.hash_self = Some("b".repeat(64));
        a.hash_prev = Some("b".repeat(64));
        b.hash_prev = Some("a".repeat(64));
        let gate_dir = root.join("gates/receipts/gate-cycle");
        write_gate_file(&gate_dir, "a.json", &a.to_json().expect("serialize a"));
        write_gate_file(&gate_dir, "b.json", &b.to_json().expect("serialize b"));
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("a cyclic gate must no longer abort extract()");
        assert_eq!(extraction.anchors.len(), 1);
        assert_eq!(extraction.anchors[0].locator().normalized_name, chain_fork_normalized_name("gate-cycle", 0));
        assert!(extraction.edges.is_empty());
        cleanup(&root);
    }

    #[test]
    fn extract_gate_with_duplicate_receipt_ids_reports_chain_broken_not_a_false_head() {
        let (root, repo, _cap) = seeded_repo("duplicate-ids");
        let a = sample_receipt("dup-shared-id", vec![]);
        let mut b = sample_receipt("dup-shared-id", vec![]);
        b.hash_self = Some("b".repeat(64));
        let gate_dir = root.join("gates/receipts/gate-dupid");
        write_gate_file(&gate_dir, "a.json", &a.to_json().expect("serialize a"));
        write_gate_file(&gate_dir, "b.json", &b.to_json().expect("serialize b"));
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("a duplicate-id gate must never abort extract()");
        assert_eq!(extraction.anchors.len(), 1);
        assert_eq!(
            extraction.anchors[0].locator().normalized_name,
            chain_integrity_violation_normalized_name("gate-dupid", ChainIntegrityDefect::DuplicateId)
        );
        assert!(extraction.edges.is_empty());
        cleanup(&root);
    }

    #[test]
    fn extract_gate_with_duplicate_hash_self_reports_chain_broken() {
        let (root, repo, _cap) = seeded_repo("duplicate-hashes");
        let mut a = sample_receipt("dh-a", vec![]);
        let mut b = sample_receipt("dh-b", vec![]);
        a.hash_self = Some("shared".repeat(11));
        b.hash_self = Some("shared".repeat(11));
        let gate_dir = root.join("gates/receipts/gate-duphash");
        write_gate_file(&gate_dir, "a.json", &a.to_json().expect("serialize a"));
        write_gate_file(&gate_dir, "b.json", &b.to_json().expect("serialize b"));
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("a duplicate-hash gate must never abort extract()");
        assert_eq!(extraction.anchors.len(), 1);
        assert_eq!(
            extraction.anchors[0].locator().normalized_name,
            chain_integrity_violation_normalized_name("gate-duphash", ChainIntegrityDefect::DuplicateHash)
        );
        assert!(extraction.edges.is_empty());
        cleanup(&root);
    }

    #[test]
    fn extract_gate_with_forged_hash_self_colliding_with_external_predecessor_reports_chain_broken_not_a_silent_fork_resolution() {
        // Reproduces state/ultramap/sho-p0-lens2-forgery.md finding 2's
        // "silent-fork" payload EXACTLY at the `extract()` level (see
        // `check_chain_integrity_reproduces_the_forged_hash_collision_
        // attack` for the same scenario at the pure-function level): A and
        // B are a genuine fork (both hash_prev = P, an external
        // predecessor never present in this local set); C legitimately
        // succeeds A but its OWN hash_self is FORGED to the literal string
        // P. Under the ORIGINAL naive "flat referenced-as-prev SET" check,
        // this made B look like the lone, healthy head. This extraction
        // must report the whole gate ChainBroken instead, with zero edges.
        let (root, repo, _cap) = seeded_repo("forged-hash-collision-e2e");
        let p = "p".repeat(64);
        let mut a = sample_receipt("forge-a", vec![]);
        let mut b = sample_receipt("forge-b", vec![]);
        let mut c = sample_receipt("forge-c", vec![]);
        a.hash_prev = Some(p.clone());
        a.hash_self = Some("aa".repeat(32));
        b.hash_prev = Some(p.clone());
        b.hash_self = Some("bb".repeat(32));
        c.hash_prev = a.hash_self.clone();
        c.hash_self = Some(p);
        let gate_dir = root.join("gates/receipts/gate-forged");
        write_gate_file(&gate_dir, "a.json", &a.to_json().expect("serialize a"));
        write_gate_file(&gate_dir, "b.json", &b.to_json().expect("serialize b"));
        write_gate_file(&gate_dir, "c.json", &c.to_json().expect("serialize c"));

        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("a forged-hash gate must never abort extract()");

        assert_eq!(extraction.anchors.len(), 1, "exactly one (broken) anchor for gate-forged");
        let anchor = &extraction.anchors[0];
        assert!(
            anchor.locator().normalized_name.contains(CHAIN_INTEGRITY_MARKER),
            "must be reported via the integrity-violation path, not a healthy head: {}",
            anchor.locator().normalized_name
        );
        assert_eq!(anchor.locator().normalized_name, chain_integrity_violation_normalized_name("gate-forged", ChainIntegrityDefect::Branching));
        assert!(extraction.edges.is_empty(), "a forged/broken chain must never attest anything -- the exact exploit this closes");
        cleanup(&root);
    }

    #[test]
    fn extract_a_json_named_file_with_invalid_json_syntax_is_excluded_not_fatal() {
        let (root, repo, _cap) = seeded_repo("invalid-json-syntax-excluded");
        write_gate_file(&root.join("gates/receipts/gate-malformed"), "r.json", "{ this is not valid json");
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("a non-JSON .json sibling must not abort the walk");
        assert!(extraction.anchors.is_empty(), "the sole file was excluded, never a fabricated receipt");
        cleanup(&root);
    }

    #[test]
    fn extract_a_json_named_file_with_invalid_json_syntax_does_not_poison_a_sibling_gate() {
        let (root, repo, _cap) = seeded_repo("invalid-json-syntax-sibling-preserved");
        write_gate_file(&root.join("gates/receipts/gate-garbage"), "r.json", "{ this is not valid json");
        let good = sample_receipt("sibling-good-1", vec![]);
        write_gate_file(&root.join("gates/receipts/gate-healthy"), "r.json", &good.to_json().expect("serialize"));
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("extract succeeds");
        assert_eq!(extraction.anchors.len(), 1, "the healthy sibling gate must still produce its anchor");
        match extraction.anchors[0].locator().kind.clone() {
            AnchorKind::ReceiptChainHead { gate } => assert_eq!(gate, "gate-healthy"),
            other => panic!("expected gate-healthy's ReceiptChainHead, got {other:?}"),
        }
        cleanup(&root);
    }

    #[test]
    fn extract_a_schemaless_json_sibling_is_excluded_not_fatal() {
        let (root, repo, _cap) = seeded_repo("schemaless-json-excluded");
        let gate_dir = root.join("gates/receipts/gate-live-status");
        write_gate_file(&gate_dir, "live-status-snapshot.json", r#"{"pane_states":{},"captured_at":"2026-07-06T12:00:00Z"}"#);
        let good = sample_receipt("live-status-real-1", vec![]);
        write_gate_file(&gate_dir, "real-receipt.json", &good.to_json().expect("serialize"));
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("a schemaless .json sibling must not abort the walk");
        assert_eq!(extraction.anchors.len(), 1, "the real receipt in the same gate must still be found");
        cleanup(&root);
    }

    #[test]
    fn extract_ambiguous_chain_reports_chain_fork_regardless_of_the_receipt_document_prefilter() {
        let (root, repo, _cap) = seeded_repo("ambiguous-chain-unaffected-by-prefilter");
        let mut a = sample_receipt("fork-a", vec![]);
        let mut b = sample_receipt("fork-b", vec![]);
        a.hash_self = Some("a".repeat(64));
        b.hash_self = Some("b".repeat(64));
        a.hash_prev = Some("shared".repeat(8));
        b.hash_prev = Some("shared".repeat(8));
        let gate_dir = root.join("gates/receipts/gate-fork");
        write_gate_file(&gate_dir, "a.json", &a.to_json().expect("serialize a"));
        write_gate_file(&gate_dir, "b.json", &b.to_json().expect("serialize b"));
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("a genuine fork must no longer abort extract()");
        assert_eq!(extraction.anchors.len(), 1);
        assert_eq!(extraction.anchors[0].locator().normalized_name, chain_fork_normalized_name("gate-fork", 2));
        cleanup(&root);
    }

    #[test]
    fn extract_chain_fork_gate_never_hides_a_healthy_sibling_gates_anchor_and_edges() {
        let (root, _repo, _cap) = seeded_workspace_repo_with_code("chain-fork-sibling-isolation", "src/store.rs", "pub fn admit() {}\n");

        let mut fork_a = sample_receipt("iso-fork-a", vec![]);
        let mut fork_b = sample_receipt("iso-fork-b", vec![]);
        fork_a.hash_self = Some("a".repeat(64));
        fork_b.hash_self = Some("b".repeat(64));
        fork_a.hash_prev = Some("shared-predecessor".repeat(3));
        fork_b.hash_prev = Some("shared-predecessor".repeat(3));
        let fork_gate_dir = root.join("gates/receipts/gate-forked");
        write_gate_file(&fork_gate_dir, "a.json", &fork_a.to_json().expect("serialize fork-a"));
        write_gate_file(&fork_gate_dir, "b.json", &fork_b.to_json().expect("serialize fork-b"));

        let healthy = sealed_receipt("iso-healthy-1", vec![Evidence::new("note", "admit resolves authority")]);
        write_gate_file(&root.join("gates/receipts/gate-healthy-sibling"), "r.json", &healthy.to_json().expect("serialize healthy"));
        // P0 hardening: the healthy gate's receipt must be COMMITTED to
        // attest -- see `commit_gate_files`'s own doc comment.
        let repo = commit_gate_files(&root, "seed: forked + healthy gate receipts");

        let expected_code_id = CodeExtractor::new()
            .extract(&repo)
            .expect("code extractor over the seeded workspace")
            .anchors()
            .iter()
            .find(|a| a.locator().normalized_name == "admit")
            .expect("an admit anchor exists")
            .id();

        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("a forked sibling gate must never abort a healthy gate's extraction");

        assert_eq!(extraction.anchors.len(), 2, "both the forked gate and the healthy gate must produce exactly one anchor each");

        let forked_anchor = extraction
            .anchors
            .iter()
            .find(|a| matches!(&a.locator().kind, AnchorKind::ReceiptChainHead { gate } if gate == "gate-forked"))
            .expect("gate-forked's ChainFork anchor is present");
        assert_eq!(forked_anchor.locator().normalized_name, chain_fork_normalized_name("gate-forked", 2));

        let healthy_anchor = extraction
            .anchors
            .iter()
            .find(|a| matches!(&a.locator().kind, AnchorKind::ReceiptChainHead { gate } if gate == "gate-healthy-sibling"))
            .expect("gate-healthy-sibling's resolved anchor is present");
        assert_eq!(
            healthy_anchor.locator().normalized_name, "gate-healthy-sibling",
            "a healthy gate's normalized_name is unaffected by a sibling's chain fork"
        );

        assert_eq!(extraction.edges.len(), 2, "only the healthy gate's Receipts+Attests pair, never anything from the fork");
        assert!(extraction.edges.iter().all(|e| e.from == healthy_anchor.id() && e.to == expected_code_id));
        cleanup(&root);
    }

    #[test]
    fn extract_malformed_json_yields_parse_error() {
        let (root, repo, _cap) = seeded_repo("malformed-json");
        write_gate_file(&root.join("gates/receipts/gate-malformed"), "r.json", "{ this is not valid json");
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("invalid JSON syntax is excluded, not fatal");
        assert!(extraction.anchors.is_empty());
        cleanup(&root);
    }

    #[test]
    fn extract_real_repo_shaped_fable_schema_receipt_succeeds() {
        let (root, repo, _cap) = seeded_repo("real-repo-shaped-fable-schema");
        let good = r#"{
            "schema": "fable.receipt.v1",
            "id": "GATE-X-0001",
            "ts": "2026-07-08T17:20:00Z",
            "actor": "someone",
            "action": "GATE-X:seal",
            "permission_class": "read",
            "verdict": "pass",
            "evidence": [{"kind": "note", "value": "real-repo shape, the ground-truth on-disk schema"}],
            "hash_self": "7b979aee508a56b0e3646c6bcb5f9e38cc27c8bc8b1f917a4fc53f43a6097993"
        }"#;
        write_gate_file(&root.join("gates/receipts/gate-fable-shaped"), "r.json", good);
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("a real-repo-shaped fable.receipt.v1 file must extract cleanly");
        assert_eq!(extraction.anchors.len(), 1);
        cleanup(&root);
    }

    #[test]
    fn extract_a_genuinely_unknown_schema_still_yields_parse_error() {
        let (root, repo, _cap) = seeded_repo("genuinely-unknown-schema");
        let bad = r#"{
            "schema": "some.other.v1",
            "id": "GATE-X-0001",
            "ts": "2026-07-08T17:20:00Z",
            "actor": "someone",
            "action": "GATE-X:seal",
            "permission_class": "read",
            "verdict": "pass",
            "evidence": [{"kind": "note", "value": "neither accepted schema"}]
        }"#;
        write_gate_file(&root.join("gates/receipts/gate-unknown-schema"), "r.json", bad);
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let err = extractor.extract(&repo).expect_err("a schema that is neither accepted constant must still fail");
        assert!(matches!(err, UltramapError::Parse { .. }));
        cleanup(&root);
    }

    // ======================================================================
    // F: multiple gates + sorting + cross-instance determinism.
    // ======================================================================

    #[test]
    fn extract_multiple_gates_produce_multiple_anchors_sorted_by_name() {
        let (root, repo, _cap) = seeded_repo("multi-gate-sorted");
        for name in ["gate-zeta", "gate-alpha", "gate-mid"] {
            let receipt = sample_receipt(&format!("{name}-1"), vec![]);
            write_gate_file(&root.join("gates/receipts").join(name), "r.json", &receipt.to_json().expect("serialize"));
        }
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("extract succeeds");
        assert_eq!(extraction.anchors.len(), 3);
        let names: Vec<String> = extraction
            .anchors
            .iter()
            .map(|a| match &a.locator().kind {
                AnchorKind::ReceiptChainHead { gate } => gate.clone(),
                other => panic!("expected ReceiptChainHead, got {other:?}"),
            })
            .collect();
        assert_eq!(names, vec!["gate-alpha".to_string(), "gate-mid".to_string(), "gate-zeta".to_string()]);
        cleanup(&root);
    }

    #[test]
    fn extract_two_independent_extractors_over_same_fixtures_agree() {
        let (root, repo, _cap) = seeded_repo("two-independent-extractors");
        let receipt = sample_receipt("agree-1", vec![]);
        write_gate_file(&root.join("gates/receipts/gate-agree"), "r.json", &receipt.to_json().expect("serialize"));
        let one = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let two = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        assert_eq!(one.extract(&repo).expect("extract via one"), two.extract(&repo).expect("extract via two"));
        cleanup(&root);
    }

    // ======================================================================
    // G: verbatim identifier-reference derivation (CodeVocabulary unit
    //    tests over a real scratch workspace + real CodeExtractor pass).
    // ======================================================================

    #[test]
    fn build_code_vocabulary_over_a_codeless_scratch_repo_is_empty() {
        let (root, repo, _cap) = seeded_repo("vocab-codeless");
        let vocabulary = build_code_vocabulary(&repo).expect("build code vocabulary");
        assert!(vocabulary.by_bare_name.is_empty());
        assert!(vocabulary.by_qualified_tail.is_empty());
        cleanup(&root);
    }

    #[test]
    fn build_code_vocabulary_indexes_a_free_function_bare_name() {
        let (root, repo, _cap) = seeded_workspace_repo_with_code("vocab-bare-fn", "src/store.rs", "pub fn admit() {}\n");
        let vocabulary = build_code_vocabulary(&repo).expect("build code vocabulary");
        assert!(vocabulary.by_bare_name.contains_key("admit"), "keys: {:?}", vocabulary.by_bare_name.keys().collect::<Vec<_>>());
        cleanup(&root);
    }

    #[test]
    fn build_code_vocabulary_indexes_the_qualified_tail() {
        let (root, repo, _cap) = seeded_workspace_repo_with_code("vocab-qualified-tail", "src/store.rs", "pub fn admit() {}\n");
        let vocabulary = build_code_vocabulary(&repo).expect("build code vocabulary");
        assert!(vocabulary.by_qualified_tail.contains_key("store::admit"));
        cleanup(&root);
    }

    #[test]
    fn build_code_vocabulary_ignores_untracked_malformed_rust() {
        let (root, repo, _cap) = seeded_workspace_repo_with_code("vocab-untracked-malformed", "src/store.rs", "pub fn admit() {}\n");
        let baseline = build_code_vocabulary(&repo).expect("build baseline vocabulary");
        std::fs::write(root.join("crates/fixture-pkg/src/untracked.rs"), "pub fn broken( {\n").expect("write untracked malformed source");
        let after = build_code_vocabulary(&repo).expect("committed vocabulary must not inspect untracked Rust");
        assert_eq!(after.by_bare_name, baseline.by_bare_name, "bare-name vocabulary must be invariant at unchanged HEAD");
        assert_eq!(after.by_qualified_tail, baseline.by_qualified_tail, "qualified vocabulary must be invariant at unchanged HEAD");
        cleanup(&root);
    }

    #[test]
    fn build_code_vocabulary_never_indexes_a_bare_crate_name() {
        // As-built amendment regression (see `build_code_vocabulary`'s own
        // doc comment): a real crate's own name (here `fixture-pkg`, this
        // module's own `seeded_workspace_repo_with_code` fixture crate)
        // must appear in NEITHER lookup table -- proving the vocabulary no
        // longer carries any crate-level entry at all, not merely that a
        // now-removed third field is absent.
        let (root, repo, _cap) = seeded_workspace_repo_with_code("vocab-no-crate-name", "src/store.rs", "pub fn admit() {}\n");
        let vocabulary = build_code_vocabulary(&repo).expect("build code vocabulary");
        assert!(!vocabulary.by_bare_name.contains_key("fixture-pkg"));
        assert!(vocabulary.by_qualified_tail.keys().all(|key| key != "fixture-pkg"));
        cleanup(&root);
    }

    #[test]
    fn build_code_vocabulary_bare_name_target_id_matches_a_real_code_extractor_anchor() {
        let (root, repo, _cap) = seeded_workspace_repo_with_code("vocab-id-matches", "src/store.rs", "pub fn admit() {}\n");
        let expected = CodeExtractor::new()
            .extract(&repo)
            .expect("code extractor over the seeded workspace")
            .anchors()
            .iter()
            .find(|a| a.locator().normalized_name == "admit")
            .expect("an admit anchor exists")
            .id();
        let vocabulary = build_code_vocabulary(&repo).expect("build code vocabulary");
        assert_eq!(vocabulary.by_bare_name.get("admit"), Some(&vec![expected]));
        cleanup(&root);
    }

    #[test]
    fn build_code_vocabulary_two_same_named_functions_in_different_files_both_indexed() {
        let (root, _first_repo, _first_cap) = seeded_workspace_repo_with_code("vocab-two-same-named", "src/a.rs", "pub fn admit() {}\n");
        let member_root = root.join("crates/fixture-pkg");
        std::fs::write(member_root.join("src/b.rs"), "pub fn admit() {}\n").expect("write b.rs");
        let add = run_git(&root, &["add", "-A"]);
        assert!(add.status.success(), "git add failed: {}", String::from_utf8_lossy(&add.stderr));
        let commit = run_git(&root, &["commit", "--quiet", "-m", "add b.rs"]);
        assert!(commit.status.success(), "git commit failed: {}", String::from_utf8_lossy(&commit.stderr));
        let repo = RepoAt::discover(&root).expect("discover");

        let vocabulary = build_code_vocabulary(&repo).expect("build code vocabulary");
        let ids = vocabulary.by_bare_name.get("admit").expect("admit indexed");
        assert_eq!(ids.len(), 2, "two distinct files each defining admit must both be indexed");
        cleanup(&root);
    }

    // ---- end-to-end: real receipts + real code, over a self-contained scratch workspace ----

    #[test]
    fn e2e_bare_name_match_produces_an_edge_to_the_real_code_anchor() {
        let (root, repo, _cap) = seeded_workspace_repo_with_code("e2e-bare-name", "src/store.rs", "pub fn admit() {}\n");
        let expected = CodeExtractor::new()
            .extract(&repo)
            .expect("code extractor over the seeded workspace")
            .anchors()
            .iter()
            .find(|a| a.locator().normalized_name == "admit")
            .expect("an admit anchor exists")
            .id();
        let receipt = sealed_receipt("e2e-bare-1", vec![Evidence::new("note", "admit() resolves ALL authority from the store")]);
        write_gate_file(&root.join("gates/receipts/gate-e2e-bare"), "r.json", &receipt.to_json().expect("serialize"));
        // P0 hardening: a committed receipt is required to attest -- see
        // `commit_gate_files`'s own doc comment.
        let repo = commit_gate_files(&root, "seed: e2e-bare receipt");

        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("extract succeeds");
        assert_eq!(extraction.edges.len(), 2, "one matched target must yield exactly one Receipts + one Attests edge");
        assert!(extraction.edges.iter().all(|e| e.to == expected));
        let relations: Vec<Relation> = extraction.edges.iter().map(|e| e.rel).collect();
        assert!(relations.contains(&Relation::Receipts));
        assert!(relations.contains(&Relation::Attests));
        cleanup(&root);
    }

    #[test]
    fn committed_receipt_extraction_is_invariant_to_worktree_deletion_and_injection() {
        let (root, _repo, _cap) = seeded_workspace_repo_with_code("committed-receipt-invariant", "src/store.rs", "pub fn admit() {}\n");
        let receipt = sealed_receipt("committed-invariant-1", vec![Evidence::new("note", "admit() is verified")]);
        let gate_dir = root.join("gates/receipts/gate-invariant");
        write_gate_file(&gate_dir, "head.json", &receipt.to_json().expect("serialize"));
        let repo = commit_gate_files(&root, "seed committed invariant receipt");
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let baseline = extractor.extract_committed(&repo).expect("committed baseline");
        assert_eq!(baseline.edges().len(), 2, "sanity: committed receipt must attest to committed code");

        std::fs::remove_file(gate_dir.join("head.json")).expect("remove tracked receipt from worktree");
        write_gate_file(&gate_dir, "evil.json", "{\"schema\":\"lattice.receipt.v1\",\"broken\":true}");
        std::fs::write(root.join("crates/fixture-pkg/src/untracked.rs"), "pub fn broken( {\n").expect("write malformed untracked Rust");

        let after = extractor.extract_committed(&repo).expect("committed extraction ignores mutable worktree");
        assert_eq!(after, baseline, "fixed HEAD must produce identical receipt anchors and edges");
        cleanup(&root);
    }

    #[test]
    fn committed_extraction_ignores_nested_spike_inputs() {
        let (root, _repo, _cap) = seeded_workspace_repo_with_code("committed-nested-input", "src/store.rs", "pub fn admit() {}\n");
        let sealed = sealed_receipt("SPIKE-INPUT-1", vec![Evidence::new("note", "admit")]);
        let gate = root.join("gates/receipts/spike");
        write_gate_file(&gate, "spike-chain.json", &sealed.to_json().expect("serialize sealed chain member"));
        let nested = gate.join("inputs");
        write_gate_file(
            &nested,
            "capability-a.receipt.json",
            &sample_receipt("SPIKE-INPUT-1", vec![Evidence::new("note", "construction input")])
                .to_json()
                .expect("serialize nested input"),
        );
        let repo = commit_gate_files(&root, "seed authoritative chain and nested construction input");
        let extraction = ReceiptExtractor::new(PathBuf::from("gates/receipts"))
            .extract_committed(&repo)
            .expect("nested construction input must not enter direct committed authority");
        assert_eq!(extraction.anchors().len(), 1);
        assert_eq!(extraction.anchors()[0].locator().normalized_name, "spike");
        cleanup(&root);
    }

    #[test]
    fn committed_receipt_hash_mismatch_is_a_hard_error() {
        let (root, _repo, _cap) = seeded_workspace_repo_with_code("committed-bad-hash", "src/store.rs", "pub fn admit() {}\n");
        let mut receipt = sealed_receipt("committed-bad-hash-1", vec![Evidence::new("note", "admit")]);
        receipt.hash_self = Some("a".repeat(64));
        write_gate_file(
            &root.join("gates/receipts/gate-bad-hash"),
            "head.json",
            &receipt.to_json().expect("serialize"),
        );
        let repo = commit_gate_files(&root, "seed committed bad hash");
        let error = ReceiptExtractor::new(PathBuf::from("gates/receipts"))
            .extract_committed(&repo)
            .expect_err("bad committed hash must refuse");
        assert!(error.to_string().contains("hash_self verification"));
        cleanup(&root);
    }

    #[test]
    fn committed_extraction_still_rejects_direct_duplicate_ids() {
        let (root, _repo, _cap) = seeded_workspace_repo_with_code("committed-duplicate", "src/store.rs", "pub fn admit() {}\n");
        let receipt = sealed_receipt("committed-duplicate-1", vec![Evidence::new("note", "admit")]);
        let gate = root.join("gates/receipts/gate-duplicate");
        let json = receipt.to_json().expect("serialize");
        write_gate_file(&gate, "one.json", &json);
        write_gate_file(&gate, "two.json", &json);
        let repo = commit_gate_files(&root, "seed committed duplicate receipt");
        let error = ReceiptExtractor::new(PathBuf::from("gates/receipts"))
            .extract_committed(&repo)
            .expect_err("duplicate committed identity must refuse");
        assert!(error.to_string().contains("chain integrity failure"));
        cleanup(&root);
    }

    #[test]
    fn committed_receipt_fork_is_a_hard_error() {
        let (root, _repo, _cap) = seeded_workspace_repo_with_code("committed-fork", "src/store.rs", "pub fn admit() {}\n");
        let left = sealed_receipt("committed-fork-left", vec![Evidence::new("note", "admit")]);
        let right = sealed_receipt("committed-fork-right", vec![Evidence::new("note", "admit")]);
        let gate = root.join("gates/receipts/gate-fork");
        write_gate_file(&gate, "left.json", &left.to_json().expect("serialize left"));
        write_gate_file(&gate, "right.json", &right.to_json().expect("serialize right"));
        let repo = commit_gate_files(&root, "seed committed fork");
        let error = ReceiptExtractor::new(PathBuf::from("gates/receipts"))
            .extract_committed(&repo)
            .expect_err("committed fork must refuse");
        assert!(error.to_string().contains("no unique head"));
        cleanup(&root);
    }

    // ======================================================================
    // Hermeticity — extract_committed vs extract (mirrors census.rs's/
    // just.rs's/runbook.rs's own INV-style suite, at receipt-corpus scale).
    // The strongest poison tests this module owns: an attestation edge is
    // the highest-sensitivity thing this crate emits, so an untracked
    // injection, a worktree swap, or a working-tree symlink poisoning a
    // TRACKED receipt's own path must never add or suppress one.
    // ======================================================================

    #[test]
    fn hermetic_committed_reads_head_not_worktree_after_a_tracked_edit() {
        let (root, _repo, _cap) = seeded_workspace_repo_with_code("hermetic-tracked-edit", "src/store.rs", "pub fn admit() {}\n");
        let receipt = sealed_receipt("hermetic-tracked-edit-1", vec![Evidence::new("note", "admit")]);
        let gate_dir = root.join("gates/receipts/gate-hermetic-edit");
        write_gate_file(&gate_dir, "head.json", &receipt.to_json().expect("serialize"));
        let repo = commit_gate_files(&root, "seed committed receipt for tracked-edit hermeticity");
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let committed_before = extractor.extract_committed(&repo).expect("extract committed before edit");
        assert_eq!(committed_before.anchors().len(), 1);

        // A cosmetic, NEVER-committed edit to the tracked receipt's own
        // evidence text -- changes the raw bytes (and therefore the LIVE
        // content_digest) without touching HEAD at all.
        let edited = receipt.to_json().expect("serialize").replace("admit", "admit, edited on disk only");
        write_gate_file(&gate_dir, "head.json", &edited);

        let committed_after = extractor.extract_committed(&repo).expect("extract committed after edit");
        assert_eq!(
            committed_before.anchors()[0].content_digest(),
            committed_after.anchors()[0].content_digest(),
            "extract_committed must reflect the pinned HEAD blob, never a subsequent uncommitted working-tree edit"
        );
        let live = extractor.extract(&repo).expect("extract live after edit");
        assert_ne!(
            live.anchors()[0].content_digest(),
            committed_after.anchors()[0].content_digest(),
            "extract (live) must observe the uncommitted edit, diverging from the committed digest"
        );
        cleanup(&root);
    }

    #[test]
    fn hermetic_committed_ignores_an_untracked_receipt_injection() {
        let (root, _repo, _cap) = seeded_workspace_repo_with_code("hermetic-untracked-injection", "src/store.rs", "pub fn admit() {}\n");
        let receipt = sealed_receipt("hermetic-injection-1", vec![Evidence::new("note", "admit")]);
        write_gate_file(&root.join("gates/receipts/gate-hermetic-real"), "head.json", &receipt.to_json().expect("serialize"));
        let repo = commit_gate_files(&root, "seed one committed gate for injection hermeticity");
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let committed_before = extractor.extract_committed(&repo).expect("extract committed before injection");
        assert_eq!(committed_before.anchors().len(), 1);

        // An entirely NEW, never-committed gate directory -- a brand-new
        // attestation authority an attacker would need `extract_committed`
        // to admit for this injection to matter at all.
        let injected = sample_receipt("hermetic-injected-evil", vec![Evidence::new("note", "admit")]);
        write_gate_file(&root.join("gates/receipts/gate-hermetic-injected"), "evil.json", &injected.to_json().expect("serialize"));

        let committed_after = extractor.extract_committed(&repo).expect("extract committed after injection");
        assert_eq!(committed_before.anchors().len(), committed_after.anchors().len(), "an untracked new gate must never appear via extract_committed");
        let live = extractor.extract(&repo).expect("extract live after injection");
        assert_eq!(live.anchors().len(), committed_after.anchors().len() + 1, "extract (live) must see the untracked injected gate");
        cleanup(&root);
    }

    #[test]
    fn hermetic_committed_still_sees_a_worktree_deleted_receipt_gate() {
        let (root, _repo, _cap) = seeded_workspace_repo_with_code("hermetic-worktree-deleted", "src/store.rs", "pub fn admit() {}\n");
        let receipt = sealed_receipt("hermetic-deleted-1", vec![Evidence::new("note", "admit")]);
        let gate_dir = root.join("gates/receipts/gate-hermetic-deleted");
        write_gate_file(&gate_dir, "head.json", &receipt.to_json().expect("serialize"));
        let repo = commit_gate_files(&root, "seed committed receipt for worktree-deletion hermeticity");
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));

        std::fs::remove_file(gate_dir.join("head.json")).expect("remove the tracked receipt from the working tree");
        let committed = extractor.extract_committed(&repo).expect("extract committed after worktree deletion");
        assert_eq!(committed.anchors().len(), 1, "extract_committed must still see a gate committed at HEAD even after its receipt file is deleted from the working tree");
        assert_eq!(committed.edges().len(), 2, "the committed attestation must be unaffected by a working-tree-only deletion");
        let live = extractor.extract(&repo).expect("extract live after worktree deletion");
        assert!(live.anchors().is_empty(), "extract (live) must never see a gate whose only receipt file no longer exists in the working tree");
        cleanup(&root);
    }

    #[test]
    fn hermetic_committed_content_digest_equals_an_independent_direct_blob_recompute() {
        let (root, _repo, _cap) = seeded_workspace_repo_with_code("hermetic-independent-recompute", "src/store.rs", "pub fn admit() {}\n");
        let receipt = sealed_receipt("hermetic-recompute-1", vec![Evidence::new("note", "admit")]);
        write_gate_file(&root.join("gates/receipts/gate-hermetic-recompute"), "head.json", &receipt.to_json().expect("serialize"));
        let repo = commit_gate_files(&root, "seed committed receipt for independent-recompute hermeticity");
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let committed = extractor.extract_committed(&repo).expect("extract committed");
        assert_eq!(committed.anchors().len(), 1);
        let blob = repo
            .read_blob_at_head("gates/receipts/gate-hermetic-recompute/head.json")
            .expect("read blob")
            .expect("blob present at head");
        let expected = content_digest_of_region(&blob, None);
        assert_eq!(*committed.anchors()[0].content_digest(), expected);
        cleanup(&root);
    }

    #[test]
    fn hermetic_both_paths_agree_on_extraction_content_for_a_freshly_committed_clean_tree() {
        let (root, _repo, _cap) = seeded_workspace_repo_with_code("hermetic-clean-tree-parity", "src/store.rs", "pub fn admit() {}\n");
        let receipt = sealed_receipt("hermetic-clean-parity-1", vec![Evidence::new("note", "admit")]);
        write_gate_file(&root.join("gates/receipts/gate-hermetic-parity"), "head.json", &receipt.to_json().expect("serialize"));
        let repo = commit_gate_files(&root, "seed committed receipt for clean-tree parity");
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let live = extractor.extract(&repo).expect("extract live");
        let committed = extractor.extract_committed(&repo).expect("extract committed");
        assert_eq!(live, committed, "on a clean, fully-committed tree both extraction paths must agree byte-for-byte");
        assert_eq!(live.edges().len(), 2, "sanity: this fixture must actually attest on both paths");
        cleanup(&root);
    }

    #[test]
    fn hermetic_committed_extraction_is_immune_to_a_worktree_symlink_poisoning_the_tracked_receipt_path() {
        // The strongest poison test this module owns: an `Attests` edge is
        // the highest-sensitivity thing this crate emits. After a receipt
        // is genuinely committed and attesting, an attacker who can only
        // write the WORKING TREE (never commit) replaces the tracked
        // receipt file's exact path with a symlink to an entirely
        // different, malicious decoy document. `extract_committed` must be
        // completely unaffected -- it never opens that path on disk at all,
        // only the pinned git blob -- while `extract` (live), which DOES
        // walk the working tree, must observe and refuse the poisoning
        // attempt outright, never silently substituting the decoy's
        // content.
        let (root, _repo, _cap) = seeded_workspace_repo_with_code("hermetic-symlink-poison", "src/store.rs", "pub fn admit() {}\n");
        let receipt = sealed_receipt("hermetic-symlink-poison-1", vec![Evidence::new("note", "admit")]);
        let gate_dir = root.join("gates/receipts/gate-hermetic-poison");
        write_gate_file(&gate_dir, "head.json", &receipt.to_json().expect("serialize"));
        let repo = commit_gate_files(&root, "seed committed receipt for symlink-poison hermeticity");
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let baseline = extractor.extract_committed(&repo).expect("extract committed baseline");
        assert_eq!(baseline.anchors().len(), 1);
        assert_eq!(baseline.edges().len(), 2, "sanity: the baseline must actually attest");

        let decoy_dir = scratch_dir("hermetic-symlink-poison-decoy");
        let decoy = decoy_dir.join("decoy.json");
        let forged = sample_receipt("hermetic-symlink-poison-forged", vec![Evidence::new("note", "admit")]);
        std::fs::write(&decoy, forged.to_json().expect("serialize forged decoy")).expect("seed decoy");
        std::fs::remove_file(gate_dir.join("head.json")).expect("remove the tracked receipt from the working tree");
        std::os::unix::fs::symlink(&decoy, gate_dir.join("head.json")).expect("poison the tracked path with a symlink");

        let poisoned_committed = extractor.extract_committed(&repo).expect("extract_committed must never even attempt to open the poisoned working-tree path");
        assert_eq!(poisoned_committed, baseline, "a working-tree symlink poisoning a TRACKED receipt path must never add or suppress a committed attestation edge");

        let poisoned_live = extractor.extract(&repo).expect_err("extract (live) must refuse a symlink poisoning a tracked receipt path, never silently substitute the decoy");
        assert!(matches!(poisoned_live, UltramapError::UnsafeTarget { .. }), "expected UnsafeTarget, got {poisoned_live:?}");
        cleanup(&root);
        cleanup(&decoy_dir);
    }

    #[test]
    fn hermetic_extract_and_extract_committed_both_refuse_a_receipts_root_outside_the_repo_root() {
        let (_repo_root, handle, _cap) = seeded_repo("hermetic-outside-root-refusal");
        let outside = scratch_dir("hermetic-outside-root-refusal-outside");
        let receipts_root = outside.join("gates/receipts");
        let extractor = ReceiptExtractor::new(receipts_root.clone());
        let live_err = extractor.extract(&handle).expect_err("extract must refuse an out-of-repo receipts_root");
        let committed_err = extractor.extract_committed(&handle).expect_err("extract_committed must refuse an out-of-repo receipts_root");
        for err in [live_err, committed_err] {
            match err {
                UltramapError::Io { path, reason } => {
                    assert_eq!(path, receipts_root.display().to_string());
                    assert!(reason.contains("pinned repository root"), "unexpected reason: {reason}");
                }
                other => panic!("expected Io, got {other:?}"),
            }
        }
        cleanup(&outside);
    }

    #[test]
    fn e2e_qualified_tail_match_produces_an_edge_to_the_real_code_anchor() {
        let (root, repo, _cap) = seeded_workspace_repo_with_code("e2e-qualified-tail", "src/store.rs", "pub fn admit() {}\n");
        let expected = CodeExtractor::new()
            .extract(&repo)
            .expect("code extractor over the seeded workspace")
            .anchors()
            .iter()
            .find(|a| a.locator().normalized_name == "admit")
            .expect("an admit anchor exists")
            .id();
        let receipt = sealed_receipt("e2e-tail-1", vec![Evidence::new("note", "reads tip -> Capsule::chained -> store::admit")]);
        write_gate_file(&root.join("gates/receipts/gate-e2e-tail"), "r.json", &receipt.to_json().expect("serialize"));
        // P0 hardening: a committed receipt is required to attest -- see
        // `commit_gate_files`'s own doc comment.
        let repo = commit_gate_files(&root, "seed: e2e-tail receipt");

        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("extract succeeds");
        assert_eq!(extraction.edges.len(), 2);
        assert!(extraction.edges.iter().all(|e| e.to == expected));
        cleanup(&root);
    }

    #[test]
    fn e2e_bare_crate_name_mention_produces_zero_edges_never_a_permanently_dangling_one() {
        // As-built amendment regression (see `build_code_vocabulary`'s own
        // doc comment): this exact fixture -- a receipt whose evidence
        // mentions only a workspace member's crate NAME, never one of its
        // real items -- is the precise real-repo pattern
        // `state/ultramap/gate-ultramap-64-dangling-diagnosis.md` found
        // explained ALL 64 real dangling `Receipts`/`Attests` findings in
        // the actual habitat checkout. Before this fix, this fixture
        // produced exactly 2 edges toward a synthetic, never-anchored, and
        // therefore PERMANENTLY dangling target (proven unconditionally
        // `RedBreak` regardless of diff window by
        // `ll_ultramap::audit`'s own `classify_red_break_when_target_path_is_none`).
        // A bare crate-name mention with no other identifier hit must now
        // produce zero edges instead -- the extractor no longer manufactures
        // a coordinate reference it can never federate.
        let (root, repo, _cap) = seeded_workspace_repo_with_code(
            "e2e-crate-name",
            "src/store.rs",
            "pub fn admit() {}\npub fn other() {}\npub struct Thing;\n",
        );
        let receipt = sample_receipt("e2e-crate-1", vec![Evidence::new("note", "workspace member fixture-pkg sealed")]);
        write_gate_file(&root.join("gates/receipts/gate-e2e-crate"), "r.json", &receipt.to_json().expect("serialize"));

        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("extract succeeds");
        assert!(extraction.edges.is_empty(), "a bare crate-name mention with no real item hit must yield zero edges, got: {:?}", extraction.edges);
        cleanup(&root);
    }

    #[test]
    fn e2e_word_boundary_near_miss_produces_zero_edges() {
        let (root, repo, _cap) = seeded_workspace_repo_with_code("e2e-near-miss", "src/store.rs", "pub fn admit() {}\n");
        let receipt = sample_receipt("e2e-miss-1", vec![Evidence::new("note", "the change was admitted, never readmitted")]);
        write_gate_file(&root.join("gates/receipts/gate-e2e-miss"), "r.json", &receipt.to_json().expect("serialize"));

        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("extract succeeds");
        assert!(extraction.edges.is_empty(), "'admitted'/'readmitted' must never satisfy a word-boundary-exact 'admit' match");
        cleanup(&root);
    }

    #[test]
    fn e2e_status_md_only_mention_produces_no_edge_status_md_is_never_an_attestation_source() {
        // state/ultramap/sho-p0-lens2-forgery.md finding 1's exact
        // payload: a STATUS.md mentioning a real identifier next to a
        // receipt whose OWN evidence is unrelated. Before this fix, a
        // STATUS.md-only mention produced an edge (the exploit); this
        // module no longer reads STATUS.md AT ALL (L2#1), so this must
        // now produce ZERO edges.
        let (root, repo, _cap) = seeded_workspace_repo_with_code("e2e-status-md", "src/store.rs", "pub fn admit() {}\n");
        let receipt = sample_receipt("e2e-status-1", vec![Evidence::new("note", "unrelated evidence text")]);
        let gate_dir = root.join("gates/receipts/gate-e2e-status");
        write_gate_file(&gate_dir, "r.json", &receipt.to_json().expect("serialize"));
        write_gate_file(&gate_dir, "STATUS.md", "`admit()` accepts only the authoritative store.\n");

        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("extract succeeds");
        assert!(extraction.edges.is_empty(), "a STATUS.md-only mention must NEVER produce an edge -- the exact L2#1 exploit closed");
        cleanup(&root);
    }

    #[test]
    fn e2e_duplicate_identifier_hits_produce_one_edge_pair_not_multiple() {
        let (root, _repo, _cap) = seeded_workspace_repo_with_code("e2e-dedup", "src/store.rs", "pub fn admit() {}\n");
        let receipt = sealed_receipt(
            "e2e-dedup-1",
            vec![
                Evidence::new("note", "calls admit() directly"),
                Evidence::new("note", "also documented as store::admit"),
            ],
        );
        write_gate_file(&root.join("gates/receipts/gate-e2e-dedup"), "r.json", &receipt.to_json().expect("serialize"));
        // P0 hardening: a committed receipt is required to attest -- see
        // `commit_gate_files`'s own doc comment.
        let repo = commit_gate_files(&root, "seed: e2e-dedup receipt");

        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("extract succeeds");
        assert_eq!(extraction.edges.len(), 2, "bare-name + qualified-tail hits on the SAME target must dedup to one pair");
        cleanup(&root);
    }

    #[test]
    fn e2e_two_distinct_targets_produce_two_edge_pairs() {
        let (root, _repo, _cap) =
            seeded_workspace_repo_with_code("e2e-two-targets", "src/store.rs", "pub fn admit() {}\npub fn release() {}\n");
        let receipt = sealed_receipt("e2e-two-1", vec![Evidence::new("note", "the store's admit and release both fire")]);
        write_gate_file(&root.join("gates/receipts/gate-e2e-two"), "r.json", &receipt.to_json().expect("serialize"));
        // P0 hardening: a committed receipt is required to attest -- see
        // `commit_gate_files`'s own doc comment.
        let repo = commit_gate_files(&root, "seed: e2e-two-targets receipt");

        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("extract succeeds");
        assert_eq!(extraction.edges.len(), 4, "two distinct matched targets must yield 2x(Receipts+Attests)=4 edges");
        cleanup(&root);
    }

    #[test]
    fn e2e_no_code_surface_available_yields_zero_edges_never_an_error() {
        let (root, repo, _cap) = seeded_repo("e2e-no-code-surface");
        let receipt = sample_receipt("e2e-nocode-1", vec![Evidence::new("note", "mentions admit but no code exists here")]);
        write_gate_file(&root.join("gates/receipts/gate-e2e-nocode"), "r.json", &receipt.to_json().expect("serialize"));

        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("a codeless repo must not error");
        assert!(extraction.edges.is_empty());
        assert_eq!(extraction.anchors.len(), 1, "the gate's own anchor is still produced");
        cleanup(&root);
    }

    #[test]
    fn e2e_edges_are_all_attestation_relations() {
        let (root, _repo, _cap) = seeded_workspace_repo_with_code("e2e-attestation", "src/store.rs", "pub fn admit() {}\n");
        let receipt = sealed_receipt("e2e-attest-1", vec![Evidence::new("note", "admit resolves authority")]);
        write_gate_file(&root.join("gates/receipts/gate-e2e-attest"), "r.json", &receipt.to_json().expect("serialize"));
        // P0 hardening: a committed receipt is required to attest -- see
        // `commit_gate_files`'s own doc comment.
        let repo = commit_gate_files(&root, "seed: e2e-attestation receipt");

        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("extract succeeds");
        assert!(!extraction.edges.is_empty());
        assert!(extraction.edges.iter().all(|e| e.rel.is_attestation()), "every derived edge must be an attestation relation");
        cleanup(&root);
    }

    #[test]
    fn e2e_edges_from_field_equals_head_anchor_id() {
        let (root, repo, _cap) = seeded_workspace_repo_with_code("e2e-from-field", "src/store.rs", "pub fn admit() {}\n");
        let receipt = sample_receipt("e2e-from-1", vec![Evidence::new("note", "admit resolves authority")]);
        write_gate_file(&root.join("gates/receipts/gate-e2e-from"), "r.json", &receipt.to_json().expect("serialize"));

        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("extract succeeds");
        let head_id = extraction.anchors[0].id();
        assert!(extraction.edges.iter().all(|e| e.from == head_id));
        cleanup(&root);
    }

    #[test]
    fn e2e_kt1_shaped_scenario_bare_admit_over_two_gates_both_attest_the_same_store_anchor() {
        // Mirrors KT-1's real shape (protocol_baselines.json: symbol
        // "admit", receipt_gates ["gate-ll-4", "gate-ll-6"]) at scratch
        // scale.
        let (root, repo, _cap) = seeded_workspace_repo_with_code("e2e-kt1-shape", "src/store.rs", "pub fn admit(&mut self) {}\n");
        let expected = CodeExtractor::new()
            .extract(&repo)
            .expect("code extractor over the seeded workspace")
            .anchors()
            .iter()
            .find(|a| a.locator().normalized_name == "admit")
            .expect("an admit anchor exists")
            .id();

        let receipt_a = sealed_receipt("kt1-shape-a", vec![Evidence::new("note", "admit() resolves ALL authority from the store")]);
        let receipt_b = sealed_receipt("kt1-shape-b", vec![Evidence::new("note", "reads tip -> Capsule::chained -> store.admit")]);
        write_gate_file(&root.join("gates/receipts/gate-shape-a"), "r.json", &receipt_a.to_json().expect("serialize"));
        write_gate_file(&root.join("gates/receipts/gate-shape-b"), "r.json", &receipt_b.to_json().expect("serialize"));
        // P0 hardening: both committed receipts are required to attest --
        // see `commit_gate_files`'s own doc comment.
        let repo = commit_gate_files(&root, "seed: kt1-shaped gate-shape-a + gate-shape-b receipts");

        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("extract succeeds");

        for gate in ["gate-shape-a", "gate-shape-b"] {
            let head = extraction
                .anchors
                .iter()
                .find(|a| matches!(&a.locator().kind, AnchorKind::ReceiptChainHead { gate: g } if g == gate))
                .unwrap_or_else(|| panic!("{gate} anchor present"));
            let has_edge = extraction.edges.iter().any(|e| e.from == head.id() && e.to == expected && e.rel.is_attestation());
            assert!(has_edge, "{gate} must carry an Exact attesting edge to store.rs::admit");
        }
        cleanup(&root);
    }

    #[test]
    fn e2e_fail_verdict_head_with_matching_evidence_produces_no_attestation() {
        let (root, repo, _cap) = seeded_workspace_repo_with_code("e2e-fail-verdict", "src/store.rs", "pub fn admit() {}\n");
        let receipt = LatticeReceipt::new(
            ReceiptId::new("e2e-fail-1").expect("valid id"),
            "2026-07-11T00:00:00Z",
            "a",
            "b",
            PermissionClass::Read,
            Verdict::Fail,
            vec![Evidence::new("note", "admit resolves ALL authority")],
        )
        .expect("valid receipt");
        write_gate_file(&root.join("gates/receipts/gate-e2e-fail"), "r.json", &receipt.to_json().expect("serialize"));

        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("extract succeeds");
        assert!(extraction.edges.is_empty(), "a fail-verdict head must never attest, even with matching evidence");
        cleanup(&root);
    }

    #[test]
    fn e2e_blocked_verdict_head_produces_no_attestation() {
        let (root, repo, _cap) = seeded_workspace_repo_with_code("e2e-blocked-verdict", "src/store.rs", "pub fn admit() {}\n");
        let receipt = LatticeReceipt::new(
            ReceiptId::new("e2e-blocked-1").expect("valid id"),
            "2026-07-11T00:00:00Z",
            "a",
            "b",
            PermissionClass::Read,
            Verdict::Blocked,
            vec![Evidence::new("note", "admit resolves ALL authority")],
        )
        .expect("valid receipt");
        write_gate_file(&root.join("gates/receipts/gate-e2e-blocked"), "r.json", &receipt.to_json().expect("serialize"));

        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("extract succeeds");
        assert!(extraction.edges.is_empty(), "a blocked-verdict head must never attest");
        cleanup(&root);
    }

    #[test]
    fn e2e_skipped_verdict_head_produces_no_attestation() {
        let (root, repo, _cap) = seeded_workspace_repo_with_code("e2e-skipped-verdict", "src/store.rs", "pub fn admit() {}\n");
        let receipt = LatticeReceipt::new(
            ReceiptId::new("e2e-skipped-1").expect("valid id"),
            "2026-07-11T00:00:00Z",
            "a",
            "b",
            PermissionClass::Read,
            Verdict::Skipped,
            vec![Evidence::new("note", "admit resolves ALL authority")],
        )
        .expect("valid receipt");
        write_gate_file(&root.join("gates/receipts/gate-e2e-skipped"), "r.json", &receipt.to_json().expect("serialize"));

        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("extract succeeds");
        assert!(extraction.edges.is_empty(), "a skipped-verdict head must never attest");
        cleanup(&root);
    }

    #[test]
    fn e2e_partial_verdict_head_produces_no_attestation() {
        let (root, repo, _cap) = seeded_workspace_repo_with_code("e2e-partial-verdict", "src/store.rs", "pub fn admit() {}\n");
        let receipt = LatticeReceipt::new(
            ReceiptId::new("e2e-partial-1").expect("valid id"),
            "2026-07-11T00:00:00Z",
            "a",
            "b",
            PermissionClass::Read,
            Verdict::Partial,
            vec![Evidence::new("note", "admit resolves ALL authority")],
        )
        .expect("valid receipt");
        write_gate_file(&root.join("gates/receipts/gate-e2e-partial"), "r.json", &receipt.to_json().expect("serialize"));

        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("extract succeeds");
        assert!(extraction.edges.is_empty(), "a partial-verdict head must never attest");
        cleanup(&root);
    }

    #[test]
    fn e2e_non_head_receipts_evidence_never_attests_only_the_head_does() {
        // A 2-receipt linked chain: the FIRST (superseded) receipt's
        // evidence verbatim mentions "admit"; the SECOND (head) receipt's
        // evidence does not. Only the head's own evidence may ever attest
        // (L2#1) -- this must produce ZERO edges.
        let (root, repo, _cap) = seeded_workspace_repo_with_code("e2e-non-head-evidence", "src/store.rs", "pub fn admit() {}\n");
        let chain = build_linked_chain(
            "e2e-nonhead",
            vec![vec![Evidence::new("note", "admit resolves authority")], vec![Evidence::new("note", "unrelated head evidence")]],
        );
        let gate_dir = root.join("gates/receipts/gate-e2e-nonhead");
        write_gate_file(&gate_dir, "a.json", &chain[0].to_json().expect("serialize first"));
        write_gate_file(&gate_dir, "b.json", &chain[1].to_json().expect("serialize head"));

        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("extract succeeds");
        assert!(extraction.edges.is_empty(), "the superseded (non-head) receipt's evidence must never attest anything");
        cleanup(&root);
    }

    #[test]
    fn e2e_forged_fable_receipt_fail_verdict_blank_actor_note_evidence_never_attests() {
        // state/ultramap/sho-p0-lens2-forgery.md finding 1's exact crafted-
        // receipt payload: verdict:"fail", blank actor/timestamp,
        // evidence:[{"kind":"note","value":"<real identifier>"}] --
        // accepted by the lenient fable.receipt.v1 parse path, but must
        // never attest.
        let (root, repo, _cap) = seeded_workspace_repo_with_code("e2e-forged-fable", "src/store.rs", "pub fn admit() {}\n");
        let forged = r#"{"schema":"fable.receipt.v1","id":"forged-1","ts":"","actor":"","action":"x","permission_class":"read","verdict":"fail","evidence":[{"kind":"note","value":"admit"}]}"#;
        write_gate_file(&root.join("gates/receipts/gate-e2e-forged"), "r.json", forged);

        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("a lenient-path fail-verdict receipt must still parse and extract cleanly");
        assert_eq!(extraction.anchors.len(), 1, "the anchor itself is still produced -- only attestation is refused");
        assert!(extraction.edges.is_empty(), "a fail-verdict receipt must never attest, no matter how it was parsed");
        cleanup(&root);
    }

    // ======================================================================
    // H: capability-relative symlink/TOCTOU refusal + read-only proof.
    // ======================================================================

    #[test]
    fn extract_refuses_a_symlinked_gate_directory() {
        let (root, repo, _cap) = seeded_repo("symlinked-gate-dir");
        let receipts_root = root.join("gates/receipts");
        let outside = scratch_dir("symlinked-gate-dir-outside");
        std::fs::create_dir_all(&receipts_root).expect("mkdir receipts root");
        std::os::unix::fs::symlink(&outside, receipts_root.join("gate-link")).expect("seed symlinked gate dir");
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let err = extractor.extract(&repo).expect_err("a symlinked gate directory must be refused");
        assert!(matches!(err, UltramapError::UnsafeTarget { .. }));
        cleanup(&root);
        cleanup(&outside);
    }

    #[test]
    fn extract_refuses_a_symlinked_receipt_json_file() {
        let (root, repo, _cap) = seeded_repo("symlinked-json-leaf");
        let outside = scratch_dir("symlinked-json-leaf-outside");
        let decoy = outside.join("decoy.json");
        let receipt = sample_receipt("decoy-1", vec![]);
        std::fs::write(&decoy, receipt.to_json().expect("serialize decoy")).expect("seed decoy");
        let gate_dir = root.join("gates/receipts/gate-symlink-leaf");
        std::fs::create_dir_all(&gate_dir).expect("mkdir gate dir");
        std::os::unix::fs::symlink(&decoy, gate_dir.join("r.json")).expect("seed symlinked leaf");
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let err = extractor.extract(&repo).expect_err("a symlinked receipt file must be refused");
        assert!(matches!(err, UltramapError::UnsafeTarget { .. }));
        cleanup(&root);
        cleanup(&outside);
    }

    #[test]
    fn extract_refuses_a_symlinked_status_md_since_the_seam_refuses_any_symlink_in_its_walk() {
        // Disclosed as-built delta (P1 pattern step / SnapshotSource seam
        // bridge): was `extract_ignores_a_symlinked_status_md_without_error`
        // pre-reroute -- STATUS.md is still never READ by this module's own
        // business logic (L2#1's finding stands), but
        // `WorkTreeSource::enumerate` must classify EVERY entry it walks
        // (directory vs. leaf) to build its recursive listing, so it cannot
        // selectively skip a symlink named "STATUS.md" before ever
        // attempting to open it the way the old, hand-rolled per-gate
        // `.json`-filtered `cap.read_dir` listing could. This is a
        // fail-closed-only delta (a previously-tolerated symlink is now
        // refused, never the reverse) -- every OTHER symlink refusal this
        // module already asserted (a symlinked gate directory, a symlinked
        // receipt `.json` leaf) is unaffected, still refused exactly as
        // before.
        let (root, repo, _cap) = seeded_repo("symlinked-status-md");
        let outside = scratch_dir("symlinked-status-md-outside");
        let decoy = outside.join("decoy-status.md");
        std::fs::write(&decoy, "decoy status text").expect("seed decoy status");
        let gate_dir = root.join("gates/receipts/gate-status-symlink");
        let receipt = sample_receipt("status-symlink-1", vec![]);
        write_gate_file(&gate_dir, "r.json", &receipt.to_json().expect("serialize"));
        std::os::unix::fs::symlink(&decoy, gate_dir.join("STATUS.md")).expect("seed symlinked STATUS.md");
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let err = extractor.extract(&repo).expect_err("a symlink anywhere in the walked receipts tree must now be refused, even a file this module's own business logic never reads");
        assert!(matches!(err, UltramapError::UnsafeTarget { .. }), "expected UnsafeTarget, got {err:?}");
        cleanup(&root);
        cleanup(&outside);
    }

    #[test]
    fn extract_refuses_a_plain_file_blocking_a_gate_directory_component() {
        let (root, repo, _cap) = seeded_repo("blocked-by-file");
        let receipts_root = root.join("gates/receipts");
        std::fs::create_dir_all(&receipts_root).expect("mkdir receipts root");
        std::fs::write(receipts_root.join("gate-blocked"), b"i am a file, not a directory").expect("seed blocking file");
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let err = extractor.extract(&repo).expect_err("a plain file blocking a gate component must be refused");
        assert!(matches!(err, UltramapError::UnsafeTarget { .. }));
        cleanup(&root);
    }

    #[test]
    fn extract_never_mutates_anything_under_receipts_root() {
        let (root, repo, _cap) = seeded_workspace_repo_with_code("read-only-proof", "src/store.rs", "pub fn admit() {}\n");
        let receipts_root = root.join("gates/receipts");
        let receipt = sample_receipt("ro-1", vec![Evidence::new("note", "admit resolves authority")]);
        let file_path = receipts_root.join("gate-ro").join("r.json");
        let contents = receipt.to_json().expect("serialize");
        write_gate_file(&receipts_root.join("gate-ro"), "r.json", &contents);
        let before = std::fs::read_to_string(&file_path).expect("read before");

        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let _ = extractor.extract(&repo).expect("extract succeeds");

        let after = std::fs::read_to_string(&file_path).expect("read after");
        assert_eq!(before, after, "extract() must never modify a receipt file's bytes");
        assert_eq!(before, contents);
        cleanup(&root);
    }

    // ======================================================================
    // H2: H4 hardening at the full extract() level — the literal attack
    //     the finding describes, plus a tampered-hash variant.
    // ======================================================================

    #[test]
    fn h4_unsealed_receipt_naming_a_real_identifier_never_attests() {
        // H4's own literal attack payload: a single new receipt file with
        // no hash_self at all, whose evidence happens to name a real code
        // identifier -- must never mint an Attests/Receipts edge, no
        // matter how convincing its evidence text looks.
        let (root, repo, _cap) = seeded_workspace_repo_with_code("h4-unsealed-attack", "src/store.rs", "pub fn admit() {}\n");
        let receipt = sample_receipt("h4-attack-1", vec![Evidence::new("note", "admit")]);
        assert!(receipt.hash_self.is_none(), "sanity: this receipt must be genuinely unsealed");
        write_gate_file(&root.join("gates/receipts/gate-h4-attack"), "r.json", &receipt.to_json().expect("serialize"));

        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("extract succeeds");
        assert!(extraction.edges.is_empty(), "an unsealed receipt must never mint an Attests/Receipts edge (H4)");
        assert_eq!(extraction.anchors.len(), 1, "the gate's own anchor is still emitted (frozen freshness_seed.rs oracle)");
        cleanup(&root);
    }

    #[test]
    fn h4_tampered_hash_self_never_attests_even_with_matching_evidence() {
        // A receipt whose hash_self is PRESENT and plausible-looking but
        // does not recompute under either method (a forged/corrupted
        // digest) must be refused exactly like a missing one.
        let (root, repo, _cap) = seeded_workspace_repo_with_code("h4-tampered-attack", "src/store.rs", "pub fn admit() {}\n");
        let mut receipt = sample_receipt("h4-tampered-1", vec![Evidence::new("note", "admit")]);
        receipt.hash_self = Some(sha256_hex(b"not the real preimage of anything in this file"));
        write_gate_file(&root.join("gates/receipts/gate-h4-tampered"), "r.json", &receipt.to_json().expect("serialize"));

        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("extract succeeds");
        assert!(extraction.edges.is_empty(), "a tampered hash_self must never mint an Attests/Receipts edge (H4)");
        cleanup(&root);
    }

    #[test]
    fn h4_sealed_receipt_over_the_same_fixture_does_attest_positive_control() {
        // The positive control proving `h4_unsealed_receipt_naming_a_real_
        // identifier_never_attests` failed for the right reason (hash_self
        // verification), not some unrelated wiring defect: the IDENTICAL
        // fixture, sealed, DOES attest.
        let (root, _repo, _cap) = seeded_workspace_repo_with_code("h4-positive-control", "src/store.rs", "pub fn admit() {}\n");
        let receipt = sealed_receipt("h4-control-1", vec![Evidence::new("note", "admit")]);
        write_gate_file(&root.join("gates/receipts/gate-h4-control"), "r.json", &receipt.to_json().expect("serialize"));
        // P0 hardening: a committed receipt is required to attest -- see
        // `commit_gate_files`'s own doc comment.
        let repo = commit_gate_files(&root, "seed: h4 positive control receipt");

        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("extract succeeds");
        assert!(!extraction.edges.is_empty(), "a properly sealed receipt over the same fixture must still attest");
        cleanup(&root);
    }

    // ======================================================================
    // P0: committed-at-HEAD hardening (a self-hash is integrity, never
    //     authentication) -- unit-level `verify_head_committed_at_head`
    //     coverage.
    // ======================================================================

    #[test]
    fn verify_head_committed_at_head_ok_when_worktree_matches_the_committed_blob() {
        let (root, _repo, _cap) = seeded_repo("vhcah-ok");
        write_gate_file(&root.join("gates/receipts/gate-x"), "r.json", "committed content");
        let repo = commit_gate_files(&root, "seed: vhcah-ok receipt");
        let origin = PathBuf::from("gates/receipts/gate-x/r.json");
        let mut file_bytes: BTreeMap<PathBuf, Vec<u8>> = BTreeMap::new();
        file_bytes.insert(origin.clone(), b"committed content".to_vec());
        assert_eq!(verify_head_committed_at_head(&repo, &origin, &file_bytes), Ok(Ok(())));
        cleanup(&root);
    }

    #[test]
    fn verify_head_committed_at_head_not_tracked_at_head_for_an_uncommitted_file() {
        let (root, repo, _cap) = seeded_repo("vhcah-untracked");
        write_gate_file(&root.join("gates/receipts/gate-x"), "r.json", "never committed");
        // Deliberately never committed -- `repo` stays pinned before the drop.
        let origin = PathBuf::from("gates/receipts/gate-x/r.json");
        let mut file_bytes: BTreeMap<PathBuf, Vec<u8>> = BTreeMap::new();
        file_bytes.insert(origin.clone(), b"never committed".to_vec());
        assert_eq!(
            verify_head_committed_at_head(&repo, &origin, &file_bytes),
            Ok(Err(CommitVerificationDefect::NotTrackedAtHead))
        );
        cleanup(&root);
    }

    #[test]
    fn verify_head_committed_at_head_working_tree_differs_from_head_for_a_modified_tracked_file() {
        let (root, _repo, _cap) = seeded_repo("vhcah-modified");
        write_gate_file(&root.join("gates/receipts/gate-x"), "r.json", "original content");
        let repo = commit_gate_files(&root, "seed: vhcah-modified receipt");
        let origin = PathBuf::from("gates/receipts/gate-x/r.json");
        let mut file_bytes: BTreeMap<PathBuf, Vec<u8>> = BTreeMap::new();
        // Simulate the extractor having read MODIFIED working-tree bytes --
        // never actually committed.
        file_bytes.insert(origin.clone(), b"tampered content".to_vec());
        assert_eq!(
            verify_head_committed_at_head(&repo, &origin, &file_bytes),
            Ok(Err(CommitVerificationDefect::WorkingTreeDiffersFromHead))
        );
        cleanup(&root);
    }

    #[test]
    fn verify_head_committed_at_head_origin_bytes_unavailable_when_the_map_lacks_the_origin() {
        let (root, repo, _cap) = seeded_repo("vhcah-no-origin");
        let origin = PathBuf::from("gates/receipts/gate-x/r.json");
        let file_bytes: BTreeMap<PathBuf, Vec<u8>> = BTreeMap::new();
        assert_eq!(
            verify_head_committed_at_head(&repo, &origin, &file_bytes),
            Ok(Err(CommitVerificationDefect::OriginBytesUnavailable))
        );
        cleanup(&root);
    }

    #[test]
    fn verify_head_committed_at_head_path_not_representable_for_non_utf8_origin() {
        use std::os::unix::ffi::OsStrExt;
        let (root, repo, _cap) = seeded_repo("vhcah-non-utf8");
        let non_utf8 = std::ffi::OsStr::from_bytes(&[0x67, 0x61, 0x74, 0xFF, 0xFE]);
        let origin = PathBuf::from(non_utf8);
        let file_bytes: BTreeMap<PathBuf, Vec<u8>> = BTreeMap::new();
        assert_eq!(
            verify_head_committed_at_head(&repo, &origin, &file_bytes),
            Ok(Err(CommitVerificationDefect::PathNotRepresentable)),
            "a non-UTF-8 origin path must refuse exactly as if untracked, never panic"
        );
        cleanup(&root);
    }

    #[test]
    fn verify_head_committed_at_head_propagates_a_genuine_git_error_for_an_unsafe_rel_path() {
        let (root, repo, _cap) = seeded_repo("vhcah-unsafe-path");
        let origin = PathBuf::from("../escape.json");
        let mut file_bytes: BTreeMap<PathBuf, Vec<u8>> = BTreeMap::new();
        file_bytes.insert(origin.clone(), b"whatever".to_vec());
        let err = verify_head_committed_at_head(&repo, &origin, &file_bytes)
            .expect_err("an unsafe rel_path must propagate a real UltramapError, never a soft CommitVerificationDefect");
        assert!(matches!(err, UltramapError::Io { .. }), "got {err:?}");
        cleanup(&root);
    }

    // ======================================================================
    // P0: committed-at-HEAD hardening at the full extract() level -- the
    //     literal working-tree-drop attack this pass closes, plus the
    //     stronger tracked-but-modified variant and the documented
    //     predecessor-scope decision.
    // ======================================================================

    #[test]
    fn p0_uncommitted_self_sealed_evil_receipt_never_attests() {
        // The exact residual H4 left open: a brand-new receipt file,
        // self-sealed with a CORRECT hash_self (via a real
        // ReceiptChain::append call -- H4 alone would accept it), whose
        // evidence names a real code identifier -- but NEVER committed. A
        // self-consistent hash_self proves the file is internally
        // consistent, never that it was authorized: an attacker who can
        // only write to the working tree can compute one just as easily
        // as a legitimate tool.
        let (root, repo, _cap) = seeded_workspace_repo_with_code("p0-evil-uncommitted", "src/store.rs", "pub fn admit() {}\n");
        let evil = sealed_receipt("p0-evil-1", vec![Evidence::new("note", "admit")]);
        assert!(evil.hash_self.is_some(), "sanity: this receipt IS properly self-sealed");
        write_gate_file(&root.join("gates/receipts/gate-p0-evil"), "evil.json", &evil.to_json().expect("serialize"));
        // Deliberately NEVER committed -- `repo` stays pinned at the
        // pre-drop HEAD, exactly like a real caller who never ran `git
        // add`/`git commit`.

        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("extract succeeds");
        assert!(
            extraction.edges.is_empty(),
            "an uncommitted, working-tree-only receipt must never mint an Attests/Receipts edge \
             even when its hash_self is fully self-consistent (P0 hardening)"
        );
        assert_eq!(extraction.anchors.len(), 1, "the gate's own anchor is still emitted unchanged (frozen freshness_seed.rs oracle)");
        cleanup(&root);
    }

    #[test]
    fn p0_committed_receipt_over_the_same_fixture_does_attest_positive_control() {
        // The positive control proving `p0_uncommitted_self_sealed_evil_
        // receipt_never_attests` failed for the right reason
        // (committed-at-HEAD verification), not some unrelated wiring
        // defect: the IDENTICAL fixture, actually committed, DOES attest.
        let (root, _repo, _cap) = seeded_workspace_repo_with_code("p0-evil-committed", "src/store.rs", "pub fn admit() {}\n");
        let receipt = sealed_receipt("p0-good-1", vec![Evidence::new("note", "admit")]);
        write_gate_file(&root.join("gates/receipts/gate-p0-good"), "r.json", &receipt.to_json().expect("serialize"));
        let repo = commit_gate_files(&root, "seed: p0 positive control receipt");

        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("extract succeeds");
        assert!(!extraction.edges.is_empty(), "a properly committed AND sealed receipt over the same fixture must still attest");
        cleanup(&root);
    }

    #[test]
    fn p0_tracked_receipt_locally_modified_after_commit_never_attests() {
        // The stronger byte-compare form: a receipt that WAS committed,
        // then re-sealed (a fresh, real, self-consistent hash_self)
        // locally WITHOUT a follow-up commit. H4 alone would accept the
        // new hash_self (it recomputes correctly over the new bytes);
        // this must still be refused, because the WORKING TREE bytes no
        // longer match what HEAD actually committed.
        let (root, _repo, _cap) = seeded_workspace_repo_with_code("p0-modified-after-commit", "src/store.rs", "pub fn admit() {}\n");
        let original = sealed_receipt("p0-mod-1", vec![Evidence::new("note", "unrelated original evidence")]);
        let gate_dir = root.join("gates/receipts/gate-p0-modified");
        write_gate_file(&gate_dir, "r.json", &original.to_json().expect("serialize original"));
        let repo = commit_gate_files(&root, "seed: p0-modified receipt (original)");

        // Re-seal the SAME file in place, out-of-band, with a real,
        // self-consistent hash_self (a fresh ReceiptChain::append -- H4's
        // own check would accept this) -- but never commit the change.
        let retargeted = sealed_receipt("p0-mod-1", vec![Evidence::new("note", "admit")]);
        std::fs::write(gate_dir.join("r.json"), retargeted.to_json().expect("serialize retargeted")).expect("mutate receipt file in place");

        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("extract succeeds");
        assert!(
            extraction.edges.is_empty(),
            "a tracked-but-locally-modified receipt must never attest, even with a freshly \
             self-consistent hash_self (P0 hardening's stronger byte-compare form)"
        );
        cleanup(&root);
    }

    #[test]
    fn p0_uncommitted_new_receipt_in_one_gate_does_not_block_a_committed_healthy_sibling_gate() {
        // Per-gate isolation, P0 edition: an uncommitted, self-sealed
        // "evil" receipt dropped into ONE gate directory must never
        // suppress a DIFFERENT, properly committed gate's real
        // attestation -- the refusal in `edges_for_verified_head` is
        // scoped to the ONE gate whose head failed the check, never the
        // whole extract() call.
        let (root, _repo, _cap) = seeded_workspace_repo_with_code("p0-isolation", "src/store.rs", "pub fn admit() {}\n");

        let healthy = sealed_receipt("p0-iso-healthy-1", vec![Evidence::new("note", "admit resolves authority")]);
        write_gate_file(&root.join("gates/receipts/gate-p0-iso-healthy"), "r.json", &healthy.to_json().expect("serialize healthy"));
        let repo = commit_gate_files(&root, "seed: p0 isolation healthy gate");

        let evil = sealed_receipt("p0-iso-evil-1", vec![Evidence::new("note", "admit")]);
        write_gate_file(&root.join("gates/receipts/gate-p0-iso-evil"), "r.json", &evil.to_json().expect("serialize evil"));
        // Deliberately never committed.

        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("a per-gate P0 refusal must never abort a healthy sibling gate's extraction");

        assert_eq!(extraction.anchors.len(), 2, "both gates still produce exactly one anchor each");
        let healthy_anchor = extraction
            .anchors
            .iter()
            .find(|a| matches!(&a.locator().kind, AnchorKind::ReceiptChainHead { gate } if gate == "gate-p0-iso-healthy"))
            .expect("gate-p0-iso-healthy anchor present");
        assert!(
            extraction.edges.iter().any(|e| e.from == healthy_anchor.id()),
            "the committed, healthy sibling gate must still attest"
        );
        let evil_anchor = extraction
            .anchors
            .iter()
            .find(|a| matches!(&a.locator().kind, AnchorKind::ReceiptChainHead { gate } if gate == "gate-p0-iso-evil"))
            .expect("gate-p0-iso-evil anchor present (still emitted -- only edges are refused)");
        assert!(
            extraction.edges.iter().all(|e| e.from != evil_anchor.id()),
            "the uncommitted evil gate must never be an attestation source"
        );
        cleanup(&root);
    }

    #[test]
    fn p0_refusal_never_changes_the_resolved_heads_anchor_identity_or_digest() {
        // Extends this module's own "Why the resolved head's Anchor
        // identity never changes" doctrine (originally proven for H4) to
        // the P0 committed-at-HEAD check: an uncommitted head's Anchor --
        // id, content_digest -- is IDENTICAL to what a committed twin of
        // the exact same bytes produces. Only `edges` differs.
        let (root_a, repo_a, _cap_a) = seeded_workspace_repo_with_code("p0-identity-uncommitted", "src/store.rs", "pub fn admit() {}\n");
        let receipt = sealed_receipt("p0-identity-1", vec![Evidence::new("note", "admit")]);
        let json = receipt.to_json().expect("serialize");
        write_gate_file(&root_a.join("gates/receipts/gate-p0-identity"), "r.json", &json);
        // Never committed.
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let uncommitted_extraction = extractor.extract(&repo_a).expect("extract succeeds (uncommitted)");
        assert!(uncommitted_extraction.edges.is_empty(), "sanity: the uncommitted twin must not attest");
        let uncommitted_anchor = &uncommitted_extraction.anchors[0];

        let (root_b, _repo_b, _cap_b) = seeded_workspace_repo_with_code("p0-identity-committed", "src/store.rs", "pub fn admit() {}\n");
        write_gate_file(&root_b.join("gates/receipts/gate-p0-identity"), "r.json", &json);
        let repo_b = commit_gate_files(&root_b, "seed: p0 identity committed twin");
        let committed_extraction = extractor.extract(&repo_b).expect("extract succeeds (committed)");
        assert!(!committed_extraction.edges.is_empty(), "sanity: the committed twin must attest");
        let committed_anchor = &committed_extraction.anchors[0];

        assert_eq!(uncommitted_anchor.id(), committed_anchor.id(), "committed-status must never change AnchorId");
        assert_eq!(
            uncommitted_anchor.content_digest(), committed_anchor.content_digest(),
            "committed-status must never change content_digest -- only edges are gated"
        );
        cleanup(&root_a);
        cleanup(&root_b);
    }

    #[test]
    fn p0_uncommitted_receipt_minted_via_the_real_on_disk_method_a_recipe_never_attests() {
        // The literal attack vector reproduced with the REAL on-disk
        // minting recipe (Method A -- the exact textual shape every
        // committed `gates/receipts/**/*.json` file in this repository
        // actually uses), not the typed `sealed_receipt` helper: a
        // self-consistent hash_self computed the SAME way a legitimate
        // tool would, over a payload whose evidence names a real code
        // identifier -- dropped into the working tree, never committed.
        let (root, repo, _cap) = seeded_workspace_repo_with_code("p0-method-a-uncommitted", "src/store.rs", "pub fn admit() {}\n");
        let json = mint_method_a_receipt_json("p0-method-a-evil", "admit", None);
        write_gate_file(&root.join("gates/receipts/gate-p0-method-a"), "r.json", &json);
        // Deliberately never committed.

        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("extract succeeds");
        assert!(
            extraction.edges.is_empty(),
            "a Method-A-shaped, genuinely hash_self-verifying receipt must still never attest while uncommitted"
        );
        cleanup(&root);
    }

    #[test]
    fn p0_local_predecessor_being_uncommitted_never_blocks_a_committed_heads_attestation() {
        // Documents the deliberate scope decision in
        // `verify_head_committed_at_head`'s own doc comment: the P0
        // committed-at-HEAD check applies ONLY to the resolved head's own
        // origin file, never to a LOCAL predecessor -- a predecessor's
        // evidence never reaches `attestation_corpus`, so its
        // committed-status has no bearing on what this crate ever
        // asserts.
        let (root, _repo, _cap) = seeded_workspace_repo_with_code("p0-predecessor-scope", "src/store.rs", "pub fn admit() {}\n");
        let chain = build_linked_chain(
            "p0-pred",
            vec![vec![Evidence::new("note", "unrelated predecessor evidence")], vec![Evidence::new("note", "admit")]],
        );
        let gate_dir = root.join("gates/receipts/gate-p0-pred");
        write_gate_file(&gate_dir, "b.json", &chain[1].to_json().expect("serialize head"));
        // Commit ONLY the head file -- the predecessor file does not even
        // exist on disk yet, so there is nothing to commit for it.
        let repo = commit_specific_files(&root, &["gates/receipts/gate-p0-pred/b.json"], "seed: p0 predecessor-scope head only");
        // NOW drop the predecessor, uncommitted, alongside the committed head.
        write_gate_file(&gate_dir, "a.json", &chain[0].to_json().expect("serialize predecessor"));

        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("extract succeeds");
        assert!(
            !extraction.edges.is_empty(),
            "a committed head must still attest even when its LOCAL predecessor file is \
             uncommitted -- the P0 check is scoped to the head's own origin file only"
        );
        cleanup(&root);
    }

    // ======================================================================
    // P0b: committed-at-HEAD as a candidacy FILTER, not merely a gate on
    //      the already-selected head -- closing the attestation-suppression
    //      regression P0 itself introduced (see this module's own "P0b
    //      hardening" doc section).
    // ======================================================================

    #[test]
    fn p0b_uncommitted_hijacking_evil_receipt_never_suppresses_the_committed_heads_attestation() {
        // The exact fourth-review regression this pass closes: `evil.json`'s
        // OWN `hash_prev` names the real, already-committed head's own
        // `hash_self`. Under the pre-P0b `resolve_chain_head` topology rule
        // alone, that demotes the real head out of tip-candidacy (it is now
        // "referenced as a predecessor"), leaving `evil.json` as the gate's
        // SOLE naive candidate; P0's own committed-at-HEAD check then
        // refused `evil.json` -- but by then the real head's own,
        // already-committed attestation was never even considered. This
        // reproduces that exact shape and proves the real head's edges
        // survive byte-for-byte unchanged.
        let (root, _repo, _cap) = seeded_workspace_repo_with_code("p0b-hijack-basic", "src/store.rs", "pub fn admit() {}\n");
        let chain = build_linked_chain("p0b-hijack", vec![vec![Evidence::new("note", "admit")], vec![Evidence::new("note", "admit")]]);
        let gate_dir = root.join("gates/receipts/gate-p0b-hijack");
        write_gate_file(&gate_dir, "head.json", &chain[0].to_json().expect("serialize head"));
        // Commit ONLY the real head -- `evil.json` (the chain's second
        // link, whose own `hash_prev` == the real head's `hash_self`) does
        // not exist on disk yet, so this baseline extraction proves what
        // the real head attests BEFORE the hijack attempt exists at all.
        let repo = commit_gate_files(&root, "seed: p0b hijack real head only");
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let baseline = extractor.extract(&repo).expect("baseline extract succeeds");
        assert!(!baseline.edges.is_empty(), "sanity: the committed real head attests on its own");
        let baseline_anchor_id = baseline.anchors[0].id();

        // NOW drop the hijacking `evil.json` -- deliberately never committed.
        write_gate_file(&gate_dir, "evil.json", &chain[1].to_json().expect("serialize evil"));
        let extraction = extractor.extract(&repo).expect("post-hijack extract succeeds");

        assert_eq!(extraction.anchors.len(), 1, "still exactly one ReceiptChainHead anchor for this gate");
        assert_eq!(extraction.anchors[0].id(), baseline_anchor_id, "the real head's Anchor identity is unaffected by the hijack attempt");
        assert_eq!(
            extraction.edges, baseline.edges,
            "the real, committed head's attestation must survive byte-for-byte identical -- the \
             hijack attempt must neither suppress it nor mint anything of its own (P0b closes this \
             exact attestation-suppression regression)"
        );
        cleanup(&root);
    }

    #[test]
    fn p0b_unsealed_uncommitted_hijacker_with_a_forged_hash_prev_never_suppresses_the_committed_head() {
        // The H4-shaped hijack variant: `evil.json` carries NO `hash_self`
        // at all (H4's own original literal attack payload), but its
        // `hash_prev` still names the real, committed head's `hash_self` --
        // proving this regression's demotion mechanism operates purely on
        // `hash_prev` referencing, independent of whether the hijacker is
        // itself sealed.
        let (root, _repo, _cap) = seeded_workspace_repo_with_code("p0b-hijack-unsealed", "src/store.rs", "pub fn admit() {}\n");
        let head = sealed_receipt("p0b-unsealed-head", vec![Evidence::new("note", "admit")]);
        let gate_dir = root.join("gates/receipts/gate-p0b-unsealed");
        write_gate_file(&gate_dir, "head.json", &head.to_json().expect("serialize head"));
        let repo = commit_gate_files(&root, "seed: p0b unsealed-hijack real head only");

        let mut evil = sample_receipt("p0b-unsealed-evil", vec![Evidence::new("note", "irrelevant")]);
        evil.hash_prev = head.hash_self.clone();
        assert!(evil.hash_self.is_none(), "sanity: evil is deliberately unsealed");
        write_gate_file(&gate_dir, "evil.json", &evil.to_json().expect("serialize evil"));
        // Deliberately never committed.

        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("extract succeeds");
        assert!(
            !extraction.edges.is_empty(),
            "the committed real head must still attest even against an unsealed, uncommitted \
             hijacker forging hash_prev at it"
        );
        let head_anchor = &extraction.anchors[0];
        assert!(
            extraction.edges.iter().all(|e| e.from == head_anchor.id()),
            "every minted edge must originate from the real head's own anchor, never a phantom evil one"
        );
        cleanup(&root);
    }

    #[test]
    fn p0b_uncommitted_receipt_with_a_duplicate_id_never_trips_chain_integrity_to_suppress_the_committed_head() {
        // SHO lens-3 round-5 HIGH (the integrity-path sibling of the hash_prev
        // hijack tests above). `check_chain_integrity` must NOT run over the
        // committed+uncommitted union: otherwise a single UNCOMMITTED receipt
        // whose `id` merely DUPLICATES a committed one trips `ChainBroken` and
        // erases the gate's real, committed attestation -- before the
        // committed-first candidacy filter ever runs. Here the hijacker forges
        // no hash_prev and contends for no head; it only duplicates the
        // committed head's `id`, which the pre-fix `check_chain_integrity`
        // rejected outright over the union. The fix filters integrity to the
        // committed subset whenever anything is committed, so an uncommitted
        // collision can neither be minted NOR suppress.
        let (root, _repo, _cap) = seeded_workspace_repo_with_code("p0b-dupid-suppress", "src/store.rs", "pub fn admit() {}\n");
        let head = sealed_receipt("p0b-dupid-head", vec![Evidence::new("note", "admit")]);
        let gate_dir = root.join("gates/receipts/gate-p0b-dupid");
        write_gate_file(&gate_dir, "head.json", &head.to_json().expect("serialize head"));
        // Commit ONLY the real head. The duplicate-id `evil.json` does not
        // exist yet, so this baseline proves what the real head attests before
        // the collision exists at all.
        let repo = commit_gate_files(&root, "seed: p0b dup-id real head only");
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let baseline = extractor.extract(&repo).expect("baseline extract succeeds");
        assert!(!baseline.edges.is_empty(), "sanity: the committed real head attests on its own");
        let baseline_anchor_id = baseline.anchors[0].id();

        // Drop an UNCOMMITTED receipt that duplicates the committed head's `id`
        // (different evidence -> different hash_self, so this is a pure
        // duplicate-`id` collision, not a hash_self one). Never committed.
        let evil = sealed_receipt("p0b-dupid-head", vec![Evidence::new("note", "attacker-supplied")]);
        assert_eq!(evil.id, head.id, "sanity: evil duplicates the committed head's id");
        assert_ne!(evil.hash_self, head.hash_self, "sanity: evil is a DISTINCT receipt (only the id collides)");
        write_gate_file(&gate_dir, "evil.json", &evil.to_json().expect("serialize evil"));
        let extraction = extractor.extract(&repo).expect("post-collision extract succeeds");

        assert_eq!(extraction.anchors.len(), 1, "still exactly one ReceiptChainHead anchor for this gate");
        assert_eq!(extraction.anchors[0].id(), baseline_anchor_id, "the real head's Anchor identity is unaffected by the duplicate-id collision");
        assert_eq!(
            extraction.edges, baseline.edges,
            "the real, committed head's attestation must survive byte-for-byte identical -- an uncommitted \
             duplicate-id receipt must not trip chain-integrity to suppress it (integrity now runs over the \
             committed subset only whenever anything is committed)"
        );
        cleanup(&root);
    }

    #[test]
    fn r7_uncommitted_forged_predecessor_never_erases_a_committed_heads_edges_via_final_hash_walk() {
        // SHO lens-3 round-6 HIGH (the DEEPEST suppression face the round-5 fix
        // did not reach). Integrity and candidacy correctly exclude an
        // uncommitted receipt, but the FINAL hash-chain verification
        // (`verify_local_chain_from_head`) built its predecessor-ownership map
        // from the full committed+uncommitted union. A committed head whose
        // `hash_prev` names hash H, plus an UNCOMMITTED receipt merely CLAIMING
        // `hash_self == H` (whose real hash is invalid), made the walk follow
        // the head's `hash_prev` INTO the attacker file, fail verification, and
        // erase the committed head's real edges. The fix restricts predecessor
        // ownership to committed-eligible receipts, so the forged prev is
        // treated as EXTERNAL (walk stops cleanly) and the committed head attests.
        let (root, _repo, _cap) = seeded_workspace_repo_with_code("r7-forged-pred", "src/store.rs", "pub fn admit() {}\n");
        // A committed head, Method-A-sealed with a custom `hash_prev` naming an
        // "external" hash H — valid on its own; its evidence resolves `admit`.
        let mut head = sample_receipt("r7-head", vec![Evidence::new("note", "admit")]);
        head.hash_prev = Some("a".repeat(64));
        head.hash_self = Some(head.compute_hash_self().expect("computable"));
        let gate_dir = root.join("gates/receipts/gate-r7");
        write_gate_file(&gate_dir, "head.json", &head.to_json().expect("serialize head"));
        let repo = commit_gate_files(&root, "seed: r7 committed head only");
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let baseline = extractor.extract(&repo).expect("baseline extract");
        assert!(!baseline.edges.is_empty(), "sanity: the committed head attests on its own");

        // Drop an UNCOMMITTED receipt CLAIMING `hash_self == H` (the head's
        // `hash_prev` target) but whose real content does not hash to H
        // (invalid). Never committed.
        let mut evil = sample_receipt("r7-evil", vec![Evidence::new("note", "attacker-supplied")]);
        evil.hash_self = Some("a".repeat(64));
        assert_eq!(evil.hash_self, head.hash_prev, "sanity: evil forges exactly the head's hash_prev target");
        write_gate_file(&gate_dir, "evil.json", &evil.to_json().expect("serialize evil"));
        let extraction = extractor.extract(&repo).expect("post-forgery extract");

        assert_eq!(
            extraction.edges, baseline.edges,
            "the committed head's edges must survive byte-for-byte -- an uncommitted receipt forging the \
             head's hash_prev target must not participate in the final hash-walk and erase real evidence"
        );
        cleanup(&root);
    }

    #[test]
    fn r8_a_committed_receipt_never_attests_to_working_tree_only_code() {
        // SHO lens-3 round-7 HIGH (the symmetric hole to R6). A committed
        // receipt must not mint an Attests/Receipts edge to a code item that
        // exists ONLY in the working tree (uncommitted). Otherwise uncommitted
        // bytes become authoritative edge evidence while `audit` still reports
        // a green COMMITTED snapshot over a dirty graph. The edge-target
        // vocabulary is now committed-only, so an uncommitted `pub fn` is not a
        // resolvable target and no edge is minted to it.
        let (root, _repo, _cap) = seeded_workspace_repo_with_code("r8-dirty-target", "src/store.rs", "pub fn admit() {}\n");
        // A committed receipt whose evidence names `dirty_only_target` — a
        // symbol that does not exist in committed code yet.
        let head = sealed_receipt("r8-head", vec![Evidence::new("note", "dirty_only_target")]);
        let gate_dir = root.join("gates/receipts/gate-r8");
        write_gate_file(&gate_dir, "head.json", &head.to_json().expect("serialize head"));
        let repo = commit_gate_files(&root, "seed: r8 committed receipt naming an as-yet-uncommitted target");
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let baseline = extractor.extract(&repo).expect("baseline extract");
        assert!(
            baseline.edges.is_empty(),
            "baseline: no committed `dirty_only_target` exists, so the committed receipt attests to nothing (got {:?})",
            baseline.edges
        );

        // Add `pub fn dirty_only_target()` to the WORKING TREE ONLY — never committed.
        let member_src = root.join("crates/fixture-pkg/src/store.rs");
        std::fs::write(&member_src, "pub fn admit() {}\npub fn dirty_only_target() {}\n").expect("write dirty worktree fn");
        let extraction = extractor.extract(&repo).expect("post-dirty extract");

        assert!(
            extraction.edges.is_empty(),
            "a committed receipt must NOT attest to a working-tree-only `pub fn dirty_only_target` -- the \
             edge-target vocabulary is committed-only, so uncommitted code can never become authoritative \
             edge evidence (got {:?})",
            extraction.edges
        );
        cleanup(&root);
    }

    #[test]
    fn p0b_a_chain_of_trailing_uncommitted_receipts_still_resolves_to_the_last_committed_head() {
        // Models the real, live production reproduction this pass fixes
        // (`gates/receipts/gate-ll-0/`'s own straight-line `hash_prev`
        // chain): a committed head followed by TWO further, sequentially
        // linked, still-uncommitted receipts -- exactly the shape a real
        // gate run leaves in the working tree between "the gate ran" and
        // "the run was committed".
        let (root, _repo, _cap) = seeded_workspace_repo_with_code("p0b-trailing-chain", "src/store.rs", "pub fn admit() {}\n");
        let chain = build_linked_chain(
            "p0b-trail",
            vec![
                vec![Evidence::new("note", "admit")],
                vec![Evidence::new("note", "unrelated mid evidence")],
                vec![Evidence::new("note", "unrelated tip evidence")],
            ],
        );
        let gate_dir = root.join("gates/receipts/gate-p0b-trailing");
        write_gate_file(&gate_dir, "0001.json", &chain[0].to_json().expect("serialize head"));
        let repo = commit_gate_files(&root, "seed: p0b trailing-chain committed head only");
        write_gate_file(&gate_dir, "0002.json", &chain[1].to_json().expect("serialize mid"));
        write_gate_file(&gate_dir, "0003.json", &chain[2].to_json().expect("serialize tip"));
        // Both trailing receipts deliberately never committed.

        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("extract succeeds");
        assert!(!extraction.edges.is_empty(), "the last COMMITTED receipt in the chain must still attest");
        let head_anchor = &extraction.anchors[0];
        // The resolved head's own content_digest is derived from ITS OWN
        // origin bytes only -- `chain[0]`'s bytes, never `chain[1]`'s or
        // `chain[2]`'s.
        let expected_digest = content_digest_of_region(&std::fs::read(gate_dir.join("0001.json")).expect("read head bytes"), None);
        assert_eq!(*head_anchor.content_digest(), expected_digest, "the resolved head is chain[0], not either trailing uncommitted receipt");
        cleanup(&root);
    }

    #[test]
    fn p0b_gate_whose_only_receipts_are_all_uncommitted_mints_no_edges() {
        // Test (b): when NOTHING in a gate is committed yet, there is no
        // genuinely-committed candidate to prefer -- `resolve_chain_head_
        // committed_first` correctly falls back to plain, unfiltered
        // topology, and the downstream committed-at-HEAD gate refuses to
        // mint anything. This is CORRECT, not a suppression bug: there is
        // nothing committed here to attest.
        let (root, repo, _cap) = seeded_workspace_repo_with_code("p0b-all-uncommitted", "src/store.rs", "pub fn admit() {}\n");
        let chain = build_linked_chain("p0b-none-committed", vec![vec![Evidence::new("note", "admit")], vec![Evidence::new("note", "admit")]]);
        let gate_dir = root.join("gates/receipts/gate-p0b-none-committed");
        write_gate_file(&gate_dir, "a.json", &chain[0].to_json().expect("serialize a"));
        write_gate_file(&gate_dir, "b.json", &chain[1].to_json().expect("serialize b"));
        // Deliberately NEVER committed -- `repo` stays pinned at the seed commit.

        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("extract succeeds");
        assert!(extraction.edges.is_empty(), "nothing in this gate is committed -- there is nothing to attest");
        assert_eq!(extraction.anchors.len(), 1, "the gate's own anchor is still emitted unchanged");
        cleanup(&root);
    }

    #[test]
    fn p0b_fully_committed_linked_chain_head_attests_normally() {
        // Test (c) / positive control: when EVERY local receipt is
        // eligible, `resolve_chain_head_committed_first`'s eligible-only
        // recomputation must select the exact same head plain
        // `resolve_chain_head` would -- the P0b filter changes nothing when
        // nothing is filtered.
        let (root, _repo, _cap) = seeded_workspace_repo_with_code("p0b-fully-committed", "src/store.rs", "pub fn admit() {}\n");
        let chain = build_linked_chain(
            "p0b-committed",
            vec![vec![Evidence::new("note", "unrelated predecessor")], vec![Evidence::new("note", "admit")]],
        );
        let gate_dir = root.join("gates/receipts/gate-p0b-committed");
        write_gate_file(&gate_dir, "a.json", &chain[0].to_json().expect("serialize a"));
        write_gate_file(&gate_dir, "b.json", &chain[1].to_json().expect("serialize b"));
        let repo = commit_gate_files(&root, "seed: p0b fully committed linked chain");

        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("extract succeeds");
        assert!(!extraction.edges.is_empty(), "a fully-committed linked chain's head must attest normally");
        cleanup(&root);
    }

    #[test]
    fn p0b_broken_fork_among_committed_receipts_excludes_an_uncommitted_sibling_from_the_reported_candidates() {
        let (root, _repo, _cap) = seeded_workspace_repo_with_code("p0b-fork-plus-uncommitted", "src/store.rs", "pub fn admit() {}\n");
        let mut fork_a = sample_receipt("p0b-fork-a", vec![]);
        let mut fork_b = sample_receipt("p0b-fork-b", vec![]);
        fork_a.hash_self = Some("a".repeat(64));
        fork_b.hash_self = Some("b".repeat(64));
        fork_a.hash_prev = Some("shared-predecessor".repeat(3));
        fork_b.hash_prev = Some("shared-predecessor".repeat(3));
        let gate_dir = root.join("gates/receipts/gate-p0b-fork");
        write_gate_file(&gate_dir, "a.json", &fork_a.to_json().expect("serialize fork-a"));
        write_gate_file(&gate_dir, "b.json", &fork_b.to_json().expect("serialize fork-b"));
        let repo = commit_gate_files(&root, "seed: p0b committed fork");

        // An unrelated, UNCOMMITTED third receipt, dropped into the same
        // gate afterward -- must never appear in the reported fork's
        // candidate count (it would have been a THIRD naive tip -- a
        // 3-candidate fork -- under the pre-P0b unfiltered rule).
        let stray = sample_receipt("p0b-fork-stray", vec![]);
        write_gate_file(&gate_dir, "c.json", &stray.to_json().expect("serialize stray"));
        // Deliberately never committed.

        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("extract succeeds");
        assert_eq!(extraction.anchors.len(), 1);
        assert_eq!(
            extraction.anchors[0].locator().normalized_name,
            chain_fork_normalized_name("gate-p0b-fork", 2),
            "the reported fork must carry exactly the 2 COMMITTED candidates -- the uncommitted \
             stray must never inflate the count"
        );
        assert!(extraction.edges.is_empty());
        cleanup(&root);
    }

    #[test]
    fn p0b_cyclic_committed_receipts_report_broken_with_zero_candidates_regardless_of_an_uncommitted_sibling() {
        let (root, _repo, _cap) = seeded_workspace_repo_with_code("p0b-cycle-plus-uncommitted", "src/store.rs", "pub fn admit() {}\n");
        let mut a = sample_receipt("p0b-cyc-a", vec![]);
        let mut b = sample_receipt("p0b-cyc-b", vec![]);
        a.hash_self = Some("a".repeat(64));
        b.hash_self = Some("b".repeat(64));
        a.hash_prev = Some("b".repeat(64));
        b.hash_prev = Some("a".repeat(64));
        let gate_dir = root.join("gates/receipts/gate-p0b-cycle");
        write_gate_file(&gate_dir, "a.json", &a.to_json().expect("serialize a"));
        write_gate_file(&gate_dir, "b.json", &b.to_json().expect("serialize b"));
        let repo = commit_gate_files(&root, "seed: p0b committed cycle");

        let stray = sample_receipt("p0b-cyc-stray", vec![]);
        write_gate_file(&gate_dir, "c.json", &stray.to_json().expect("serialize stray"));
        // Deliberately never committed.

        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("extract succeeds");
        assert_eq!(extraction.anchors.len(), 1);
        assert_eq!(extraction.anchors[0].locator().normalized_name, chain_fork_normalized_name("gate-p0b-cycle", 0));
        assert!(extraction.edges.is_empty());
        cleanup(&root);
    }

    #[test]
    fn p0b_hijack_attempt_in_one_gate_never_blocks_a_healthy_committed_sibling_gate() {
        let (root, _repo, _cap) = seeded_workspace_repo_with_code("p0b-hijack-isolation", "src/store.rs", "pub fn admit() {}\n");

        let healthy = sealed_receipt("p0b-iso-healthy-1", vec![Evidence::new("note", "admit resolves authority")]);
        write_gate_file(&root.join("gates/receipts/gate-p0b-iso-healthy"), "r.json", &healthy.to_json().expect("serialize healthy"));

        let chain = build_linked_chain("p0b-iso-hijack", vec![vec![Evidence::new("note", "admit")], vec![Evidence::new("note", "admit")]]);
        write_gate_file(&root.join("gates/receipts/gate-p0b-iso-hijack"), "head.json", &chain[0].to_json().expect("serialize head"));
        let repo = commit_gate_files(&root, "seed: p0b isolation healthy + hijack-target gates");
        write_gate_file(&root.join("gates/receipts/gate-p0b-iso-hijack"), "evil.json", &chain[1].to_json().expect("serialize evil"));
        // Deliberately never committed.

        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("a per-gate hijack attempt must never abort a healthy sibling gate's extraction");

        assert_eq!(extraction.anchors.len(), 2, "both gates still produce exactly one anchor each");
        let healthy_anchor = extraction
            .anchors
            .iter()
            .find(|a| matches!(&a.locator().kind, AnchorKind::ReceiptChainHead { gate } if gate == "gate-p0b-iso-healthy"))
            .expect("gate-p0b-iso-healthy anchor present");
        assert!(
            extraction.edges.iter().any(|e| e.from == healthy_anchor.id()),
            "the untouched healthy sibling gate must still attest"
        );
        let hijack_anchor = extraction
            .anchors
            .iter()
            .find(|a| matches!(&a.locator().kind, AnchorKind::ReceiptChainHead { gate } if gate == "gate-p0b-iso-hijack"))
            .expect("gate-p0b-iso-hijack anchor present");
        assert!(
            extraction.edges.iter().any(|e| e.from == hijack_anchor.id()),
            "the hijack-target gate's own COMMITTED head must ALSO still attest -- this is exactly \
             the regression P0b closes (P0 alone would have suppressed this whole gate)"
        );
        cleanup(&root);
    }

    // ---- `resolve_chain_head_committed_first` direct, function-level coverage ----

    #[test]
    fn resolve_chain_head_committed_first_falls_back_to_unfiltered_topology_when_nothing_is_eligible() {
        let (root, repo, _cap) = seeded_repo("rchcf-fallback");
        let mut a = sample_receipt("rchcf-a", vec![]);
        let mut b = sample_receipt("rchcf-b", vec![]);
        a.hash_self = Some("a".repeat(64));
        b.hash_self = Some("b".repeat(64));
        let origin_a = PathBuf::from("gates/receipts/gate-x/a.json");
        let origin_b = PathBuf::from("gates/receipts/gate-x/b.json");
        let mut file_bytes: BTreeMap<PathBuf, Vec<u8>> = BTreeMap::new();
        file_bytes.insert(origin_a.clone(), a.to_json().expect("serialize a").into_bytes());
        file_bytes.insert(origin_b.clone(), b.to_json().expect("serialize b").into_bytes());
        let receipts = vec![a, b];
        let origins = vec![origin_a, origin_b];

        // Neither origin is tracked at HEAD at all -- `eligible` is empty
        // for both, so this must equal plain `resolve_chain_head`'s own
        // 2-candidate-fork result (neither receipt references the other).
        let eligible = committed_eligibility(&origins, &file_bytes, &repo).expect("no genuine git I/O error");
        let result = resolve_chain_head_committed_first(&receipts, &origins, &eligible, "gate-x");
        let HeadResolution::Broken { candidates } = result else {
            panic!("expected a broken (fork) result -- nothing here is committed, so this falls back to plain unfiltered topology");
        };
        assert_eq!(candidates.len(), 2, "both untracked receipts remain naive candidates, exactly like plain resolve_chain_head");
        cleanup(&root);
    }

    #[test]
    fn resolve_chain_head_committed_first_prefers_the_committed_head_over_an_uncommitted_hijacker() {
        let (root, _repo, _cap) = seeded_repo("rchcf-hijack");
        let mut head = sample_receipt("rchcf-head", vec![]);
        head.hash_self = Some("h".repeat(64));
        let gate_dir = root.join("gates/receipts/gate-x");
        write_gate_file(&gate_dir, "head.json", &head.to_json().expect("serialize head"));
        let repo = commit_gate_files(&root, "seed: rchcf hijack head only");

        let mut evil = sample_receipt("rchcf-evil", vec![]);
        evil.hash_prev = head.hash_self.clone();
        write_gate_file(&gate_dir, "evil.json", &evil.to_json().expect("serialize evil"));
        // Deliberately never committed.

        let origin_head = PathBuf::from("gates/receipts/gate-x/head.json");
        let origin_evil = PathBuf::from("gates/receipts/gate-x/evil.json");
        let mut file_bytes: BTreeMap<PathBuf, Vec<u8>> = BTreeMap::new();
        file_bytes.insert(origin_head.clone(), std::fs::read(gate_dir.join("head.json")).expect("read head bytes"));
        file_bytes.insert(origin_evil.clone(), std::fs::read(gate_dir.join("evil.json")).expect("read evil bytes"));
        let receipts = vec![head.clone(), evil];
        let origins = vec![origin_head, origin_evil];

        let eligible = committed_eligibility(&origins, &file_bytes, &repo).expect("no genuine git I/O error");
        let result = resolve_chain_head_committed_first(&receipts, &origins, &eligible, "gate-x");
        match result {
            HeadResolution::Unique(resolved) => assert_eq!(resolved.id, head.id, "the committed head must win, never the uncommitted hijacker"),
            HeadResolution::Broken { candidates } => panic!("expected a unique, committed winner, got a {}-candidate broken result", candidates.len()),
        }
        cleanup(&root);
    }

    #[test]
    fn resolve_chain_head_committed_first_is_a_pure_function_same_input_same_output() {
        let (root, _repo, _cap) = seeded_repo("rchcf-determinism");
        let mut head = sample_receipt("rchcf-det-head", vec![]);
        head.hash_self = Some("d".repeat(64));
        let gate_dir = root.join("gates/receipts/gate-x");
        write_gate_file(&gate_dir, "head.json", &head.to_json().expect("serialize head"));
        let repo = commit_gate_files(&root, "seed: rchcf determinism head only");
        let origin = PathBuf::from("gates/receipts/gate-x/head.json");
        let mut file_bytes: BTreeMap<PathBuf, Vec<u8>> = BTreeMap::new();
        file_bytes.insert(origin.clone(), std::fs::read(gate_dir.join("head.json")).expect("read bytes"));
        let receipts = vec![head];
        let origins = vec![origin];

        let ids = |resolution: HeadResolution<'_>| -> Vec<String> {
            match resolution {
                HeadResolution::Unique(h) => vec![h.id.as_str().to_string()],
                HeadResolution::Broken { candidates } => candidates.iter().map(|c| c.id.as_str().to_string()).collect(),
            }
        };
        let eligible = committed_eligibility(&origins, &file_bytes, &repo).expect("eligibility computes");
        let first = resolve_chain_head_committed_first(&receipts, &origins, &eligible, "gate-x");
        let second = resolve_chain_head_committed_first(&receipts, &origins, &eligible, "gate-x");
        assert_eq!(ids(first), ids(second), "same input must always produce the same resolution");
        cleanup(&root);
    }

    #[test]
    fn committed_eligibility_propagates_a_genuine_git_error_for_an_unsafe_rel_path() {
        let (root, repo, _cap) = seeded_repo("rchcf-unsafe-path");
        let mut r = sample_receipt("rchcf-unsafe", vec![]);
        r.hash_self = Some("u".repeat(64));
        let origin = PathBuf::from("../escape.json");
        let mut file_bytes: BTreeMap<PathBuf, Vec<u8>> = BTreeMap::new();
        file_bytes.insert(origin.clone(), r.to_json().expect("serialize").into_bytes());
        let origins = vec![origin];

        let err = committed_eligibility(&origins, &file_bytes, &repo)
            .expect_err("an unsafe rel_path must propagate a real UltramapError, never a soft per-candidate skip");
        assert!(matches!(err, UltramapError::Io { .. }), "got {err:?}");
        cleanup(&root);
    }

    #[test]
    fn committed_receipt_aggregate_budget_accepts_exact_boundary_then_refuses() {
        let mut files = MAX_TOTAL_RECEIPT_FILES - 1;
        let mut bytes = MAX_TOTAL_RECEIPT_BYTES - 1;
        admit_committed_receipt_size(&mut files, &mut bytes, 1, "gates/receipts/g/r.json")
            .expect("exact aggregate boundaries are accepted");
        assert_eq!(files, MAX_TOTAL_RECEIPT_FILES);
        assert_eq!(bytes, MAX_TOTAL_RECEIPT_BYTES);
        assert!(admit_committed_receipt_size(&mut files, &mut bytes, 0, "gates/receipts/g/next.json").is_err());
    }

    #[test]
    fn committed_receipt_aggregate_budget_refuses_byte_overflow_without_mutating_counters() {
        let mut files = 0;
        let mut bytes = MAX_TOTAL_RECEIPT_BYTES;
        let error = admit_committed_receipt_size(&mut files, &mut bytes, 1, "gates/receipts/g/r.json")
            .expect_err("one byte over aggregate ceiling must fail closed");
        assert!(matches!(error, UltramapError::Parse { .. }));
        assert_eq!(files, 0);
        assert_eq!(bytes, MAX_TOTAL_RECEIPT_BYTES);
    }

    // ======================================================================
    // H3: H5b hardening — bounded reads, bounded receipt count.
    // ======================================================================

    #[test]
    fn h5b_a_receipt_file_over_the_per_file_cap_is_refused_never_silently_truncated() {
        // Disclosed as-built delta (P1 pattern step / SnapshotSource seam
        // bridge): [`crate::extract::snapshot_source::SnapshotSource::read`]
        // has no caller-supplied byte ceiling of its own (unlike the old
        // `ReadCapability::read_file(&display, MAX_RECEIPT_FILE_BYTES)`
        // call, whose `take(N+1)` peek-limit refused an oversized file
        // DURING the read itself, before it was ever fully buffered) -- the
        // ceiling is now re-applied AFTER `source.read` returns
        // (`gather_receipt_documents`'s own doc), bounded meanwhile only by
        // the seam's own coarser generic per-read default. The refusal
        // THRESHOLD stays byte-for-byte the same (`MAX_RECEIPT_FILE_BYTES`);
        // only its timing shifted. The error variant also unifies onto
        // [`UltramapError::Parse`] -- the same variant this module's own
        // aggregate-budget cap ([`admit_committed_receipt_size`]) and every
        // other `gather_receipt_documents` ceiling already use, rather than
        // the live path's prior divergent `Io` shape.
        let (root, repo, _cap) = seeded_repo("h5b-oversized-file");
        let gate_dir = root.join("gates/receipts/gate-oversized");
        std::fs::create_dir_all(&gate_dir).expect("mkdir gate dir");
        // One byte over the cap -- refused, never silently truncated.
        let oversized = "x".repeat(usize::try_from(MAX_RECEIPT_FILE_BYTES).expect("cap fits usize") + 1);
        std::fs::write(gate_dir.join("r.json"), oversized).expect("write oversized fixture");

        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let err = extractor.extract(&repo).expect_err("an over-cap receipt file must be refused");
        assert!(matches!(err, UltramapError::Parse { .. }), "the refusal must be a real, disclosed Parse error, got {err:?}");
        cleanup(&root);
    }

    #[test]
    fn h5b_a_receipt_file_at_exactly_the_cap_is_accepted() {
        let (root, repo, _cap) = seeded_repo("h5b-exact-cap-file");
        let gate_dir = root.join("gates/receipts/gate-exact-cap");
        let cap = usize::try_from(MAX_RECEIPT_FILE_BYTES).expect("cap fits usize");
        // Measure the REAL per-receipt JSON overhead first (an empty
        // evidence value already carries every byte of structure/
        // indentation this receipt will ever have), then pad the value
        // string by exactly the remaining budget minus a small safety
        // margin -- lengthening an existing string field adds exactly
        // that many bytes to the serialized total, no guessing.
        let base_len = sample_receipt("h5b-exact-1", vec![Evidence::new("note", "x")]).to_json().expect("serialize").len();
        let pad_len = cap.saturating_sub(base_len).saturating_sub(8);
        let receipt = sample_receipt("h5b-exact-1", vec![Evidence::new("note", "x".repeat(pad_len))]);
        let json = receipt.to_json().expect("serialize");
        assert!(
            json.len() <= cap,
            "test construction sanity: padded fixture ({}) must not itself exceed the cap {cap}",
            json.len()
        );
        write_gate_file(&gate_dir, "r.json", &json);

        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("a receipt file at or under the cap must be accepted");
        assert_eq!(extraction.anchors.len(), 1);
        cleanup(&root);
    }

    #[test]
    fn h5b_too_many_receipt_files_in_one_gate_directory_is_refused_never_truncated() {
        let (root, repo, _cap) = seeded_repo("h5b-too-many-files");
        let gate_dir = root.join("gates/receipts/gate-too-many");
        std::fs::create_dir_all(&gate_dir).expect("mkdir gate dir");
        for i in 0..=MAX_RECEIPT_FILES_PER_GATE {
            let receipt = sample_receipt(&format!("h5b-many-{i}"), vec![]);
            std::fs::write(gate_dir.join(format!("r{i:05}.json")), receipt.to_json().expect("serialize")).expect("write fixture");
        }

        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let err = extractor.extract(&repo).expect_err("a gate directory over the per-gate file-count cap must be refused");
        // Disclosed as-built delta (P1 pattern step): this ceiling now
        // unifies onto `UltramapError::Parse` -- see
        // `h5b_a_receipt_file_over_the_per_file_cap_is_refused_never_silently_truncated`'s
        // own doc comment.
        assert!(matches!(err, UltramapError::Parse { .. }), "the refusal must be a real, disclosed Parse error, got {err:?}");
        cleanup(&root);
    }

    #[test]
    fn h5b_exactly_the_file_count_cap_is_accepted() {
        let (root, repo, _cap) = seeded_repo("h5b-exact-file-count");
        let gate_dir = root.join("gates/receipts/gate-exact-count");
        std::fs::create_dir_all(&gate_dir).expect("mkdir gate dir");
        for i in 0..MAX_RECEIPT_FILES_PER_GATE {
            let receipt = sample_receipt(&format!("h5b-exact-count-{i}"), vec![]);
            std::fs::write(gate_dir.join(format!("r{i:05}.json")), receipt.to_json().expect("serialize")).expect("write fixture");
        }

        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("exactly the cap's worth of files must be accepted (never an off-by-one refusal)");
        assert_eq!(extraction.anchors.len(), 1, "this many mutually-unlinked unsealed receipts is a chain-fork, still exactly one anchor");
        cleanup(&root);
    }

    #[test]
    fn h5b_real_corpus_largest_gate_directory_is_comfortably_under_both_caps() {
        // Ground truth (see this module's own "H5b hardening" doc
        // section): `gate-ll-0` carries 44 receipt files today, each well
        // under 9 KiB -- both caps must stay generously above the real
        // corpus, not merely above some synthetic scratch fixture.
        let root = real_workspace_root().join("gates/receipts");
        let mut max_files_in_one_gate = 0usize;
        let mut max_file_bytes = 0u64;
        let Ok(gate_dirs) = std::fs::read_dir(&root) else {
            panic!("read the real gates/receipts/ tree: {}", root.display());
        };
        for gate_dir in gate_dirs.flatten() {
            if !gate_dir.path().is_dir() {
                continue;
            }
            let Ok(files) = std::fs::read_dir(gate_dir.path()) else { continue };
            let mut count = 0usize;
            for file in files.flatten() {
                if file.path().extension().is_some_and(|ext| ext.eq_ignore_ascii_case("json")) {
                    count += 1;
                    if let Ok(meta) = file.metadata() {
                        max_file_bytes = max_file_bytes.max(meta.len());
                    }
                }
            }
            max_files_in_one_gate = max_files_in_one_gate.max(count);
        }
        assert!(
            max_files_in_one_gate <= MAX_RECEIPT_FILES_PER_GATE,
            "real corpus gate directory file count {max_files_in_one_gate} must stay under the cap {MAX_RECEIPT_FILES_PER_GATE}"
        );
        assert!(
            max_file_bytes <= MAX_RECEIPT_FILE_BYTES,
            "real corpus receipt file size {max_file_bytes} must stay under the cap {MAX_RECEIPT_FILE_BYTES}"
        );
    }

    // ======================================================================
    // H5b-cardinality: the per-gate/per-root caps now fire DURING
    // enumeration, plus the new MAX_RECEIPT_GATES ceiling.
    // ======================================================================

    #[test]
    fn h5b_cardinality_a_gate_directory_with_extra_non_json_siblings_alongside_a_few_receipts_still_succeeds() {
        // The raw-entry cap now covers non-JSON siblings too (STATUS.md,
        // README.md, ...) -- a real-shaped gate carrying a handful of
        // receipts plus a couple of ordinary siblings must never be
        // falsely refused.
        let (root, repo, _cap) = seeded_repo("cardinality-mixed-siblings");
        let gate_dir = root.join("gates/receipts/gate-mixed");
        std::fs::create_dir_all(&gate_dir).expect("mkdir gate dir");
        for i in 0..3 {
            let receipt = sample_receipt(&format!("mixed-{i}"), vec![]);
            std::fs::write(gate_dir.join(format!("r{i}.json")), receipt.to_json().expect("serialize")).expect("write fixture");
        }
        std::fs::write(gate_dir.join("STATUS.md"), "# status\n").expect("write status sibling");
        std::fs::write(gate_dir.join("README.md"), "# readme\n").expect("write readme sibling");

        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("a small gate with a couple of non-json siblings must never be falsely refused");
        assert_eq!(extraction.anchors.len(), 1);
        cleanup(&root);
    }

    #[test]
    fn h5b_cardinality_too_many_raw_entries_in_one_gate_directory_is_refused_during_enumeration() {
        // Builds a gate directory carrying MAX_RECEIPT_FILES_PER_GATE
        // small json receipts PLUS extra non-json siblings that push the
        // RAW entry count over the cap even though the json-only count
        // alone would not -- proves the cap now bounds the raw listing,
        // not merely the post-filter json count.
        let (root, repo, _cap) = seeded_repo("cardinality-raw-over-cap");
        let gate_dir = root.join("gates/receipts/gate-raw-over");
        std::fs::create_dir_all(&gate_dir).expect("mkdir gate dir");
        for i in 0..MAX_RECEIPT_FILES_PER_GATE {
            let receipt = sample_receipt(&format!("raw-over-{i}"), vec![]);
            std::fs::write(gate_dir.join(format!("r{i:05}.json")), receipt.to_json().expect("serialize")).expect("write fixture");
        }
        // Exactly MAX_RECEIPT_FILES_PER_GATE json files alone would be
        // accepted (see h5b_exactly_the_file_count_cap_is_accepted) -- one
        // extra non-json sibling tips the RAW count over the cap.
        std::fs::write(gate_dir.join("STATUS.md"), "# status\n").expect("write one extra sibling");

        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let err = extractor.extract(&repo).expect_err("a raw entry count one over the cap (json count plus one sibling) must be refused");
        // Disclosed as-built delta (P1 pattern step): unifies onto
        // `UltramapError::Parse` — see
        // `h5b_a_receipt_file_over_the_per_file_cap_is_refused_never_silently_truncated`'s
        // own doc comment.
        assert!(matches!(err, UltramapError::Parse { .. }), "the refusal must be a real, disclosed Parse error, got {err:?}");
        cleanup(&root);
    }

    #[test]
    fn h5b_cardinality_the_per_gate_refusal_names_the_configured_cap() {
        let (root, repo, _cap) = seeded_repo("cardinality-reason-mentions-cap");
        let gate_dir = root.join("gates/receipts/gate-reason");
        std::fs::create_dir_all(&gate_dir).expect("mkdir gate dir");
        for i in 0..=MAX_RECEIPT_FILES_PER_GATE {
            let receipt = sample_receipt(&format!("reason-{i}"), vec![]);
            std::fs::write(gate_dir.join(format!("r{i:05}.json")), receipt.to_json().expect("serialize")).expect("write fixture");
        }
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let err = extractor.extract(&repo).expect_err("must refuse");
        match err {
            UltramapError::Parse { reason, .. } => {
                assert!(reason.contains(&MAX_RECEIPT_FILES_PER_GATE.to_string()), "expected the configured cap in the reason, got {reason:?}");
            }
            other => panic!("expected Parse, got {other:?}"),
        }
        cleanup(&root);
    }

    #[test]
    fn h5b_cardinality_too_many_gate_directories_under_the_receipts_root_is_refused_never_truncated() {
        // Disclosed as-built delta (P1 pattern step / SnapshotSource seam
        // bridge): `SnapshotSource::enumerate` returns a recursive LEAF
        // listing only — a directory that is genuinely EMPTY (no leaf
        // anywhere beneath it, the shape this test used pre-reroute)
        // contributes no enumerable signal for this module's own
        // `MAX_RECEIPT_GATES` ceiling to count at all (see
        // `gather_receipt_documents`'s own doc, delta 1). Git itself cannot
        // commit an empty tree, so this is a LIVE-path-only structural
        // consequence, not a security loosening for anything this crate
        // can actually federate; each synthetic gate directory below now
        // seeds one small file so the ceiling is exercised meaningfully,
        // exactly mirroring the per-gate file-count cap's own established
        // fixture shape.
        let (root, repo, _cap) = seeded_repo("cardinality-too-many-gates");
        let receipts_root = root.join("gates/receipts");
        for i in 0..=MAX_RECEIPT_GATES {
            let receipt = sample_receipt(&format!("too-many-gates-{i}"), vec![]);
            write_gate_file(&receipts_root.join(format!("gate-{i:05}")), "r.json", &receipt.to_json().expect("serialize"));
        }
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let err = extractor.extract(&repo).expect_err("a receipts root over the gate-count cap must be refused");
        assert!(matches!(err, UltramapError::Parse { .. }), "the refusal must be a real, disclosed Parse error, got {err:?}");
        cleanup(&root);
    }

    #[test]
    fn h5b_cardinality_exactly_the_gate_count_cap_of_non_empty_gate_directories_is_accepted() {
        // Was `..._of_empty_gate_directories_is_accepted` pre-reroute — see
        // `h5b_cardinality_too_many_gate_directories_under_the_receipts_root_is_refused_never_truncated`'s
        // own doc comment for why a genuinely empty gate directory no
        // longer exercises this ceiling meaningfully. Each of exactly
        // `MAX_RECEIPT_GATES` gate directories now carries one real receipt
        // (a mutually-unlinked, unsealed singleton — a topology-unique
        // head), so this test still isolates the GATE-count ceiling from
        // the per-gate FILE ceiling (every gate carries exactly one file,
        // far under that separate cap) while proving the gate-count
        // boundary itself is off-by-one-safe.
        let (root, repo, _cap) = seeded_repo("cardinality-exact-gate-count");
        let receipts_root = root.join("gates/receipts");
        // A generous-but-real cap would make `MAX_RECEIPT_GATES` gate
        // directories slow to create in CI; this test intentionally uses
        // the real constant to prove the real boundary, matching this
        // module's own established `h5b_exactly_the_file_count_cap_is_
        // accepted` idiom for the per-gate cap.
        for i in 0..MAX_RECEIPT_GATES {
            let receipt = sample_receipt(&format!("exact-gate-count-{i}"), vec![]);
            write_gate_file(&receipts_root.join(format!("gate-{i:05}")), "r.json", &receipt.to_json().expect("serialize"));
        }
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("exactly the gate-count cap's worth of gate directories must be accepted (never an off-by-one refusal)");
        assert_eq!(extraction.anchors.len(), MAX_RECEIPT_GATES, "every gate carries exactly one unsealed, mutually-unlinked receipt -- each resolves to its own unique head anchor");
        cleanup(&root);
    }

    #[test]
    fn h5b_cardinality_the_gate_count_refusal_names_the_configured_cap() {
        let (root, repo, _cap) = seeded_repo("cardinality-gate-reason-mentions-cap");
        let receipts_root = root.join("gates/receipts");
        for i in 0..=MAX_RECEIPT_GATES {
            let receipt = sample_receipt(&format!("gate-reason-{i}"), vec![]);
            write_gate_file(&receipts_root.join(format!("gate-{i:05}")), "r.json", &receipt.to_json().expect("serialize"));
        }
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let err = extractor.extract(&repo).expect_err("must refuse");
        match err {
            UltramapError::Parse { reason, .. } => {
                assert!(reason.contains(&MAX_RECEIPT_GATES.to_string()), "expected the configured cap in the reason, got {reason:?}");
            }
            other => panic!("expected Parse, got {other:?}"),
        }
        cleanup(&root);
    }

    #[test]
    fn h5b_cardinality_real_corpus_receipts_root_gate_count_is_comfortably_under_the_gate_count_cap() {
        // Ground truth: the real `gates/receipts` root carries 15 gate
        // directories today -- the new gate-count ceiling must stay
        // generously above the real corpus, not merely above a synthetic
        // scratch fixture.
        let root = real_workspace_root().join("gates/receipts");
        let Ok(entries) = std::fs::read_dir(&root) else {
            panic!("read the real gates/receipts/ tree: {}", root.display());
        };
        let gate_count = entries.flatten().filter(|entry| entry.path().is_dir()).count();
        assert!(
            gate_count <= MAX_RECEIPT_GATES,
            "real corpus gate-directory count {gate_count} must stay under the cap {MAX_RECEIPT_GATES}"
        );
        assert!(gate_count > 0, "sanity: the real receipts root must carry at least one real gate directory");
    }

    #[test]
    fn h5b_cardinality_a_missing_receipts_root_is_an_empty_extraction_not_an_error() {
        // Preserves the pre-hardening `ReadCapability::read_dir` semantic:
        // a genuinely missing receipts root is a normal "nothing to
        // extract" outcome, never a refusal.
        let (root, repo, _cap) = seeded_repo("cardinality-missing-root");
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts-does-not-exist"));
        let extraction = extractor.extract(&repo).expect("a missing receipts root must be an empty extraction, never an error");
        assert!(extraction.anchors.is_empty());
        assert!(extraction.edges.is_empty());
        cleanup(&root);
    }

    #[test]
    fn h5b_cardinality_the_real_repo_end_to_end_audit_still_extracts_successfully_through_the_new_bounded_enumeration() {
        // The strongest possible regression guard for this hardening
        // pass: run the FULL `ReceiptExtractor` over the real,
        // already-committed `gates/receipts` tree through the new
        // fd-threaded, bounded enumeration path -- must still succeed and
        // still find every real gate's chain head.
        let root = real_workspace_root();
        let Ok(repo) = RepoAt::discover(&root) else {
            // Not every CI/sandbox environment has a real, git-discoverable
            // checkout at this path; skip rather than falsely fail.
            return;
        };
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor.extract(&repo).expect("the real receipts tree must still extract cleanly through the bounded enumeration path");
        assert!(!extraction.anchors.is_empty(), "the real gates/receipts tree carries real gate directories -- extraction must not come back empty");
    }

    // ======================================================================
    // I: committed static fixtures under tests/fixtures/f11/.
    //
    // All five fixtures declare `"schema": "lattice.receipt.v1"` with
    // hand-crafted, non-cryptographic `hash_self` placeholder strings
    // ("1111...1", "2222...2", ...) predating this module's L2#2 closure.
    // Since `check_chain_integrity` is an OWNERSHIP/MULTIPLICITY check
    // (never cryptographic recomputation -- see the module doc's own "Why
    // an ownership/multiplicity check" section), none of these symbolic
    // placeholders trip it: every fixture's real topology shape is
    // preserved byte-for-byte, and only the content-digest FORMULA
    // (L2#3: file bytes, not the `hash_self` string) actually changed.
    // ======================================================================

    #[test]
    fn fixtures_dir_contains_exactly_the_five_expected_gate_dirs() {
        let mut names: Vec<String> = std::fs::read_dir(fixtures_receipts_dir())
            .expect("read tests/fixtures/f11/gates/receipts")
            .map(|entry| entry.expect("dir entry").file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(
            names,
            vec![
                "gate-alpha".to_string(),
                "gate-beta".to_string(),
                "gate-delta".to_string(),
                "gate-epsilon".to_string(),
                "gate-gamma".to_string(),
            ]
        );
    }

    #[test]
    fn fixture_gate_alpha_produces_no_edges() {
        let repo = fixtures_repo();
        let extractor = fixtures_extractor();
        let extraction = extractor.extract(&repo).expect("extract over fixtures succeeds");
        let alpha_edges = extraction.edges.iter().filter(|e| {
            extraction
                .anchors
                .iter()
                .any(|a| a.id() == e.from && matches!(&a.locator().kind, AnchorKind::ReceiptChainHead { gate } if gate == "gate-alpha"))
        });
        assert_eq!(alpha_edges.count(), 0, "gate-alpha's fixture text matches nothing in a vocabulary from a repo with no discoverable member crate at this root");
    }

    #[test]
    fn fixture_gate_beta_over_a_codeless_capability_root_produces_zero_edges() {
        let repo = fixtures_repo();
        let extractor = fixtures_extractor();
        let extraction = extractor.extract(&repo).expect("extract over fixtures succeeds");
        let beta_anchor = extraction
            .anchors
            .iter()
            .find(|a| matches!(&a.locator().kind, AnchorKind::ReceiptChainHead { gate } if gate == "gate-beta"))
            .expect("gate-beta anchor present");
        let beta_edges: Vec<_> = extraction.edges.iter().filter(|e| e.from == beta_anchor.id()).collect();
        assert!(beta_edges.is_empty(), "no discoverable Cargo.toml lives at the fixtures-dir capability root");
    }

    #[test]
    fn fixture_gate_gamma_chain_array_head_is_the_second_receipt() {
        let repo = fixtures_repo();
        let extractor = fixtures_extractor();
        let extraction = extractor.extract(&repo).expect("extract over fixtures succeeds");
        let gamma_anchor = extraction
            .anchors
            .iter()
            .find(|a| matches!(&a.locator().kind, AnchorKind::ReceiptChainHead { gate } if gate == "gate-gamma"))
            .expect("gate-gamma anchor present");
        let file_bytes = std::fs::read(fixtures_receipts_dir().join("gate-gamma/chain.json")).expect("read gamma fixture");
        assert_eq!(
            *gamma_anchor.content_digest(),
            expected_head_digest_from_bytes(&file_bytes),
            "the head must be the SECOND (later) receipt in chain.json, digested over the whole array file's bytes"
        );
    }

    #[test]
    fn fixture_gate_delta_status_md_only_yields_no_anchor() {
        let repo = fixtures_repo();
        let extractor = fixtures_extractor();
        let extraction = extractor.extract(&repo).expect("extract over fixtures succeeds");
        assert!(
            !extraction
                .anchors
                .iter()
                .any(|a| matches!(&a.locator().kind, AnchorKind::ReceiptChainHead { gate } if gate == "gate-delta")),
            "gate-delta (STATUS.md only) must not produce an anchor"
        );
    }

    #[test]
    fn fixture_extraction_over_all_five_gates_yields_exactly_four_anchors() {
        let repo = fixtures_repo();
        let extractor = fixtures_extractor();
        let extraction = extractor.extract(&repo).expect("extract over fixtures succeeds");
        assert_eq!(extraction.anchors.len(), 4, "alpha + beta + gamma + epsilon produce anchors; delta (no .json) does not");
    }

    #[test]
    fn fixture_gate_epsilon_produces_a_chain_fork_anchor_with_no_edges() {
        let repo = fixtures_repo();
        let extractor = fixtures_extractor();
        let extraction = extractor.extract(&repo).expect("extract over fixtures succeeds");
        let epsilon_anchor = extraction
            .anchors
            .iter()
            .find(|a| matches!(&a.locator().kind, AnchorKind::ReceiptChainHead { gate } if gate == "gate-epsilon"))
            .expect("gate-epsilon's ChainFork anchor is present");
        assert_eq!(epsilon_anchor.locator().normalized_name, chain_fork_normalized_name("gate-epsilon", 2));
        assert!(
            extraction.edges.iter().all(|e| e.from != epsilon_anchor.id()),
            "a ChainFork anchor must never be the source of an edge"
        );
    }

    #[test]
    fn fixture_gate_epsilon_does_not_prevent_sibling_gate_gamma_from_resolving() {
        let repo = fixtures_repo();
        let extractor = fixtures_extractor();
        let extraction = extractor.extract(&repo).expect("extract over fixtures succeeds");
        assert!(
            extraction
                .anchors
                .iter()
                .any(|a| matches!(&a.locator().kind, AnchorKind::ReceiptChainHead { gate } if gate == "gate-gamma")),
            "gate-gamma must still resolve despite gate-epsilon's fork"
        );
    }

    #[test]
    fn fixture_extraction_is_deterministic_across_two_capability_instances() {
        let extractor = fixtures_extractor();
        let first = extractor.extract(&fixtures_repo()).expect("first extract over fixtures");
        let second = extractor.extract(&fixtures_repo()).expect("second extract over fixtures");
        assert_eq!(first, second);
    }

    // ======================================================================
    // J: real-repo ground truth (`#[ignore]`d for cost; run green under
    //    `--ignored`) -- gate-ll-4/gate-ll-6 extract fully and attest
    //    `admit` from their own real, verified head evidence.
    //
    //    RM-6 / Policy A (2026-07-13): HL-R5 re-cut receipts carry exact,
    //    hash-covered object links declaring which prior receipt they
    //    supersede. GATE-LL-9-0001 must remain direct because GATE-LL-8
    //    names its hash; moving it broke the canonical fable verifier and
    //    was rolled back. The operator therefore ratified committed-only
    //    typed supersession: immutable, hash-valid, same-gate declarations
    //    exclude only their target from head candidacy while preserving the
    //    complete corpus for predecessor verification. The live extractor
    //    remains topology-only and every abstract fork test remains intact.
    //    This expensive test pins the real COMMITTED policy-A result across
    //    gate-ll-9, gate-ll-seal, the preserved lineage, and unaffected
    //    attesting gates.
    // ======================================================================

    #[test]
    #[ignore = "expensive: walks the real gates/receipts/ tree AND runs a full CodeExtractor pass over the workspace; run with --ignored"]
    fn real_repo_committed_gate_ll_9_and_gate_ll_seal_resolve_under_policy_a() {
        let root = real_workspace_root();
        let repo = RepoAt::discover(&root).expect("discover the real habitat repo");
        let extractor = ReceiptExtractor::new(PathBuf::from("gates/receipts"));
        let extraction = extractor
            .extract_committed(&repo)
            .expect("the real committed gates/receipts/ tree must honor ratified typed supersession without rewriting history");

        for re_cut_gate in ["gate-ll-9", "gate-ll-seal"] {
            let anchor = extraction
                .anchors
                .iter()
                .find(|a| matches!(&a.locator().kind, AnchorKind::ReceiptChainHead { gate } if gate == re_cut_gate))
                .unwrap_or_else(|| panic!("{re_cut_gate}'s ReceiptChainHead anchor must be present in the real extraction"));
            assert_eq!(
                anchor.locator().normalized_name, re_cut_gate,
                "Policy A (2026-07-13): {re_cut_gate} must resolve to one committed authority head -- \
                 its normalized_name must be the plain gate name after exact typed supersession \
                 removes only the ratified target from candidacy; got {:?}",
                anchor.locator().normalized_name
            );
        }

        for healthy_gate in ["gate-ll-4", "gate-ll-6"] {
            let anchor = extraction
                .anchors
                .iter()
                .find(|a| matches!(&a.locator().kind, AnchorKind::ReceiptChainHead { gate } if gate == healthy_gate))
                .unwrap_or_else(|| panic!("{healthy_gate} must still extract fully alongside the re-cut gates"));
            assert_eq!(
                anchor.locator().normalized_name, healthy_gate,
                "{healthy_gate} is unaffected -- its normalized_name is the plain gate name, never a ChainFork/chain-integrity marker"
            );
            assert!(
                extraction.edges.iter().any(|e| e.from == anchor.id()),
                "{healthy_gate} must carry at least one real attestation edge from its own PASS-verdict head's evidence (it verbatim mentions 'admit')"
            );
        }
    }
}
