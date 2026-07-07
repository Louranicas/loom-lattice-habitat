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
//!
//! # P4 module map (GATE-LL-4, `gate-map.toml`; contract seq 3038)
//!
//! Scaffolded by the P4 A1 architect (this amendment) per
//! `P4_COMMS_PLANE_SCHEMATICS_LL20260707.md` — every `pub mod` line, the
//! `ll-agent` dependency edge, and the frozen shared-type files below are
//! pre-registered so the seven P4 builder fibers (plus the R2 `deny.toml`
//! fiber, which owns no file under this crate) share zero write-path
//! collisions. See `DESIGN_P4.md` (minted at P4 seal) for the as-built
//! record; until then this doc block + each module's own header is the
//! authority.
//!
//! - [`blackboard`] — **T4.1**: the 12-table blackboard, migrations-as-truth.
//!   `blackboard::schema` (row types + [`blackboard::schema::TableSchema`])
//!   is FROZEN by this architect pass — [`dispatch`], [`consent`], and
//!   [`receipt_coverage`] read it without ever editing it. T4.1's write
//!   lease is `blackboard/migrations.rs` + `blackboard/store.rs` (+ its own
//!   `blackboard/mod.rs` re-export additions and `tests/schema_parity.rs`).
//! - [`dispatch`] — **T4.2**: typed-command queue + READBACK-SEAL. Ratified
//!   D2 (conductor seq 3036): every send gates through
//!   [`dispatch::permit::SendPermit`] (frozen here — the compile-impossible-
//!   bypass token wrapping `ll_agent::authority::actuation::
//!   actuation_send_permitted`, never re-implemented, DO-NOT-RE-MINT), and
//!   composes delivery/readback through the frozen [`dispatch::sink::
//!   ReadbackSink`] adapter trait rather than depending on `ll-daemon`
//!   directly (`ll-daemon` implements the trait in its own later wiring
//!   task using `ll-daemon::readback::ReadbackLedger` — composed, not
//!   re-minted). T4.2's write lease: `dispatch/queue.rs` (+ any further
//!   files T4.2 adds under `dispatch/`, e.g. `command.rs`) + `tests/
//!   dispatch_seal.rs` (the zero-interleaved-writes property test + the
//!   corpus-through-`SendPermit` 0-unsafe-sends test, both possible in this
//!   crate directly since `ll-comms -> ll-agent` is already a real,
//!   cycle-free dependency edge — no `ll-daemon` detour needed).
//! - [`bridges`] — **T4.3**: bridge registry + breaker FSM (federation with
//!   honesty). [`bridges::breaker::BreakerState`] and [`bridges::registry::
//!   BridgeId`]/[`bridges::url::BridgeUrl`] are frozen here (D4: Hermes
//!   Glass, `ll-glass` T4.4b, renders breaker health from `BreakerState`
//!   without depending on any bridge-client internals). T4.3's write lease:
//!   `bridges/probe.rs` (+ any further bridge-client files) + `tests/
//!   breakers.rs` (recorded-probe fixtures, R-7).
//! - [`consent`] — **T4.5**: consent/envelope admission enforcement over
//!   `blackboard::schema::{BayRow, ConsentAuditRow}`. Write lease:
//!   `consent/envelope.rs` + `consent/audit.rs` + `tests/envelopes.rs`.
//! - [`ladder`] — **T4.4a**: comms ladder descent policy.
//!   [`ladder::rung::Rung`] is frozen here (D4: Hermes Glass renders rung
//!   health from it). Write lease: `ladder/descent.rs`.
//! - [`receipt_coverage`] — **T4.6** (R-15/NA-5): receipt-coverage
//!   reconciler over `gates/gate-map.toml`'s expected-receipts list.
//!   [`receipt_coverage::verdict::CoverageVerdict`]/[`receipt_coverage::
//!   verdict::CoverageReport`] are frozen here (D4: Warden Glass, `ll-glass`
//!   T4.4b, renders invariant #9 from these without depending on the
//!   reconciler's gate-map-parsing internals). Write lease:
//!   `receipt_coverage/reconciler.rs` + `receipt_coverage/expected.rs` +
//!   `tests/receipt_coverage.rs`.
//!
//! T4.4b (Hermes/Warden Glass) and T4.7 (Review Glass, judge-liveness) live
//! in `ll-glass::modules::{hermes,warden,review}` (a different crate; this
//! architect pass added the `ll-glass -> ll-comms` dependency edge for
//! exactly this read). The R2 fiber (supply-chain gate) owns repo-root
//! `deny.toml` + a `scripts/` entry — no file under this crate or `ll-glass`.
#![forbid(unsafe_code)]

pub mod attention;
pub mod attention_budget;
pub mod blackboard;
pub mod bridges;
pub mod consent;
pub mod dispatch;
pub mod ladder;
pub mod receipt_coverage;
pub mod reception;
