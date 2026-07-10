//! `ll-loom` — Loom Engine: contracts, genomes binding, lifecycle FSM, stacks, scoring ledger, Loom Test lint. Boundary: no pane/terminal code, no provider SDKs.
//!
//! LL-GENESIS-20260705 · P2 (T2.1): `LoomContract` v1 — the loom-lattice
//! `ll-loom` extension of the vendored `habitat.loom_contract.v1` schema
//! (`/home/louranicas/claude-code-workspace/schemas/loom_contract.schema.json`,
//! read-only source; see [`contract`] module docs for the extension
//! rationale). Census: this package is a canonical member of
//! `gates/member-manifest.toml` (GATE-LL-0 byte-match law).
//!
//! P2 (T2.2): [`lifecycle`] (the `LoomState` finite-state machine, `Drafted`
//! through `Retired`) and [`seating`] (envelope-checked bay seating +
//! identity/memory/receipt-preserving reseating) — see each module's docs
//! for the transition table and seat-time invariants.
//!
//! P2 (T2.4): [`scoring`] (the receipt-backed [`scoring::ScoringLedger`],
//! its append-only [`scoring::ScoringRow`]s, and visible-formula computed
//! views) and [`metabolize`] (the [`metabolize::MetabolizeDoor`]
//! single-door, receipted admission policy over
//! `ll_memory::CapsuleStore`'s tamper-evident capsule persistence — DAG
//! edge `ll-loom -> ll-memory -> ll-core`, no cycle).
//!
//! P2 (T2.7, amends T2.4's door): [`capsule_decay`] — capsule TTL evaluation
//! and confidence decay against a real, caller-supplied clock (never a tick
//! counter — the tick-clock scar), the judged `metabolize --re-audit`
//! re-pass/drop-to-advisory policy, and the genome-upgrade re-audit trigger
//! (R-14/NA-4). An expired-TTL capsule drops to
//! [`ll_memory::capsule::CapsuleAuthority::Advisory`] — never silently
//! deleted, never left authoritative. The genome `--reconcile-seed` path
//! stays ADVISORY-ONLY through the human door (R-14/NA-9, P7) — this module
//! deliberately implements no seed-write path at all.
//!
//! Remaining T2.3/T2.5-T2.6 surfaces (genome binding, stacks, MVP loop, Loom
//! Test lint) land per the fiber ownership map in `DESIGN_P0.md`/`DESIGN_P1.md`;
//! module surfaces and boundary laws per `specs/ARCHITECTURE_CRATES.md`
//! sections 1-2 (binding).
#![forbid(unsafe_code)]

mod contract;
pub mod capsule_decay;
pub mod gating;
pub mod lifecycle;
pub mod metabolize;
pub mod scoring;
pub mod seating;

pub use capsule_decay::{
    apply_ttl, decay_confidence, evaluate_ttl, on_genome_upgrade, re_audit, Clock, ReAuditJudge,
    ReAuditOutcome, ReAuditReceipt,
};
pub use contract::{
    CapabilityFloor, ContractError, LoomContract, LoomEnvelope, LoomIdentity, LoomType, ProofFloor,
    LOOM_CONTRACT_SCHEMA, LOOM_CONTRACT_SCHEMA_VERSION,
};
pub use lifecycle::{LifecycleError, LoomState};
pub use metabolize::{AdmitReceipt, MetabolizeDoor, MetabolizeError};
pub use scoring::{ScoringError, ScoringLedger, ScoringRow};
pub use seating::{reseat, seat, Seat, SeatError, SeatPlacement};
