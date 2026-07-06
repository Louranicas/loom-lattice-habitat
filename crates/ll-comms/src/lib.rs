//! `ll-comms` — blackboard (migrations = schema truth), dispatch queue +
//! readback-seal, attention ledger, bridge registry + breaker FSM, comms
//! ladder. Boundary: no terminal emulator internals.
//!
//! LL-GENESIS-20260705 · P3 (Attention + Reception). Census: this package is a
//! canonical member of `gates/member-manifest.toml` (GATE-LL-0 byte-match
//! law). This crate's P3 surface is minted by three disjoint,
//! per-module-leased fibers whose file ownership is recorded in `DESIGN_P3.md`
//! (module surfaces + boundary laws per `specs/ARCHITECTURE_CRATES.md` §1-2,
//! binding). The `pub mod` lines, dependency set, and module stubs below were
//! pre-registered by the P3 architect (amendment A1) so coder fibers only ever
//! fill bodies inside their own listed files — never this file or `Cargo.toml`.
//!
//! # P3 module map (GATE-LL-3 + GATE-LL-RECEPTION, gate-map.toml)
//!
//! - [`attention`] — **T3.3**: the Attention Ledger — derived-Done state
//!   (idle + unseen), the pane->bay->lattice priority rollup (property-tested
//!   law: parent priority = max of children, monotone under child updates),
//!   tab-badge feed rows, the ranked Attention-Inbox float model, and the
//!   type-enforced ack/silence receipts (silence-without-receipt is
//!   STRUCTURALLY impossible — the only silence path consumes a minted
//!   receipt). Foundation fiber: mints the shared `Priority` + ledger row
//!   types the other two fibers read.
//! - [`reception`] — **T3.6**: NA-1 KEYSTONE (R-11/F8) — the
//!   `lattice://reception` READ-ONLY afferent topic model (a READ, not a
//!   mutation — render-purity preserved), the interaction ledger (dwell,
//!   ignore-rate, act-vs-clear, saturation), the reception-breadth north-metric
//!   second axis, and the GATE-LL-RECEPTION hermetic-lane receipt path. Reads
//!   [`attention`]. CRITICAL: never edit `gate-map.toml`'s `[mvp]` section;
//!   GATE-LL-RECEPTION MVP-blocking status is TBC-at-T0.0 and stays TBC.
//! - [`attention_budget`] — **T3.7**: NA-7 (R-17, amends T3.3, P4-facing) —
//!   the lattice-wide attention-load budget, operator-saturation alarm,
//!   silence-debt audit, and aging hand-signal (✋) escalation. Reads
//!   [`attention`] ledger types (read-dependency); extends GATE-LL-3 attention
//!   receipts (the GATE-LL-4-facing half is tracked in gate-map, not built
//!   here).
//!
//! # Cross-fiber type contract (`DESIGN_P3.md` §4, binding)
//!
//! [`attention`] is the foundation fiber (build wave 1): it mints `Priority`,
//! the ledger/inbox/badge row types, and the silence-receipt discipline.
//! [`reception`] and [`attention_budget`] (build wave 2) consume that surface
//! read-only. Every state-changing arrow mints a receipt; the real-clock
//! fail-safe holds (absent/unreadable clock => decay NOTHING).
#![forbid(unsafe_code)]

pub mod attention;
pub mod attention_budget;
pub mod reception;
