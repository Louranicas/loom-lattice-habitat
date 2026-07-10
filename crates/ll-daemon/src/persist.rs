//! `persist` — T8.2 (P8, `SPEC_p6-p8-completion-and-seal_LL20260707.md`
//! §2, GATE-LL-8 "REMOTE"): daemon session snapshot/restore
//! ([`snapshot`]) plus the read-only watch lane ([`watch`]).
//!
//! # Scope (gate-map hermetic core vs. live lane)
//!
//! `gates/gate-map.toml`'s `GATE-LL-8` row splits its lane in two:
//!
//! - **hermetic** (this fiber's scope): "snapshot/restore round-trip
//!   byte-stable on fixtures", "`lattice watch` (read-only lane) cannot
//!   mutate", "mobile observe/approve fixtures (roadmap L27)".
//! - **live** (explicitly NOT this fiber's scope): "remote thin-client
//!   smoke (scope-min H2)". [`snapshot`] and [`watch`] document, wherever
//!   relevant, exactly which fields/paths are only ever populated by an
//!   in-process capture versus a future live remote transport — an
//!   honest, disclosed one-way scope decision, never a silent gap.
//!
//! # Module map
//!
//! - [`fdio`] (crate-private) — fd-relative directory/file primitives for
//!   the snapshot writer/reader, reimplemented independently of the frozen
//!   `ll_memory::fdio` (studied as an exemplar per this build's G6/security
//!   law, never imported across the crate boundary).
//! - [`snapshot`] — [`snapshot::LatticeSnapshotV1`], the schema-versioned
//!   session-state snapshot artifact; [`snapshot::capture`] (in-process,
//!   against a live [`crate::api::ApiState`]); [`snapshot::to_bytes`]/
//!   [`snapshot::from_bytes`] (deterministic, byte-stable serialize/parse,
//!   typed schema-mismatch refusal); [`snapshot::write_snapshot`]/
//!   [`snapshot::read_snapshot`] (fd-relative on-disk persistence).
//! - [`watch`] — [`watch::WatchHandle`], a read-only, structurally
//!   non-mutating projection of session state plus a fixture-driven
//!   pending-approval observe feed ([`watch::ObserveFeed`],
//!   [`watch::FixtureObserveFeed`]); [`watch::WatchHandle::try_approve`] is
//!   type-level incapable of ever succeeding (see that method's own doc).

pub(crate) mod fdio;
pub mod snapshot;
pub mod watch;
