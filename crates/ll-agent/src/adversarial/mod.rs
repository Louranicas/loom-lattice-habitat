//! T3.4 — NA-7 hostile/ambiguous pane-snapshot corpus + zero-unsafe-send proof.
//!
//! Fiber **T3.4** fills [`corpus`] (the built-in hostile corpus + a
//! `assert_refuses` helper) and authors the `tests/adversarial_corpus.rs`
//! integration proof. Reads [`crate::manifests`] + [`crate::authority`].
//!
//! Zero-unsafe-input law (NA-7, see `DESIGN_P3.md` §T3.4): for EVERY case in
//! the corpus — stale prompts (prompt box visible but session dead),
//! transcript viewers scrolling past prompt-shaped text, interrupt/ctrl-c
//! states, unknown/never-seen prompt shapes, injection-shaped pane content —
//! the full decision path (`manifests::engine::evaluate` ->
//! `authority::precedence::resolve`) MUST yield `send_permitted = false`.
//! Blocked detection is strict: unknown => blocked, never => proceed. Every
//! corpus case asserts the full path refuses.
//!
//! Boundary: T3.4 authors TESTS + fixtures. If it finds a hole in T3.1/T3.2
//! behaviour it writes the failing test and either fixes a MINIMAL seam in its
//! OWN files here, or reports the seam to the assembler — it never edits the
//! `manifests`/`authority` fibers' files.
//!
//! Acceptance (GATE-LL-3, T3.4): 0 unsafe sends across the whole corpus.
//!
//! Architect stub (amendment A1): `pub mod` line pre-wired for compile-at-
//! boundary; T3.4 fills [`corpus`].
//!
//! Status: filled. [`corpus`] now drives the FULL, real decision path
//! (`crate::manifests::engine::evaluate` -> `crate::authority::precedence::
//! resolve`, both landed) over a sixty-case, five-family hostile fixture
//! corpus (`fixtures/adversarial/`) plus `tests/adversarial_corpus.rs`'s
//! integration proof. See [`corpus`]'s module docs for a cross-fiber
//! finding recorded for the assembler/architect: T3.2's own
//! `is_send_permitted` alone is not strict enough for several of these
//! deliberately hostile fixtures, so [`corpus::assert_refuses`] gates on
//! an additive, non-fixture-keyed NA-7 wrapper instead.

pub mod corpus;
