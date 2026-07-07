//! Bay Glass modules v1 — Command Glass (Bay 1), Dev Glass (Bays 3-4), and
//! Fleet Glass (Bays 5-7), per `specs/TAB_TOPOLOGY_AND_GLASS.md` §5
//! (`DESIGN_P1.md` T1.4 row).
//!
//! # Single-host stance
//!
//! Per `DESIGN_P0.md` §2 ("glass-* beyond glass-spine: single-host stance"),
//! every bay glass module in this tree compiles **inside** `ll-glass` —
//! no per-module package is minted. Each module owns exactly one
//! `lattice://` topic (the S1008517 one-helper-one-JSON anti-storm law,
//! `DESIGN_P1.md` §1) and ships a fixture corpus (healthy / degraded /
//! stale / flood) exercising its own render pipeline end to end.
//!
//! # Cross-fiber contract
//!
//! This subdirectory (`src/modules/**`) plus the one `mod modules;` wiring
//! line in `lib.rs` is the entirety of the T1.4 fiber's write surface
//! (`DESIGN_P1.md` §3 fiber-ownership table). Every module here consumes
//! the T1.2 render kit ([`crate::renderkit`]) and contract loader
//! ([`crate::contract`]) exactly as frozen at their B1 seal — nothing in
//! `renderkit`, `contract`, or `fleeting` is edited by this tree.
//!
//! # P4 addition (GATE-LL-4, `P4_COMMS_PLANE_SCHEMATICS_LL20260707.md` §5/§8)
//!
//! [`hermes`] and [`warden`] (fiber **T4.4b**) and [`review`] (fiber
//! **T4.7**) are three new, disjoint module directories scaffolded by the
//! P4 A1 architect pass, each reading frozen shared types this crate's new
//! `ll-comms` dependency edge exposes (`ll_comms::bridges::breaker::
//! BreakerState`, `ll_comms::ladder::rung::Rung`,
//! `ll_comms::receipt_coverage::verdict::CoverageVerdict`) — a read-only
//! crate dependency, never a fork of `ll-comms`'s reconciler/bridge-client
//! internals. Neither T4.4b nor T4.7 edits `command/`, `dev/`, `fleet/`, or
//! `support.rs` (the T1.4 fiber's frozen P1 surface).

pub mod command;
pub mod dev;
pub mod fleet;
pub mod hermes;
pub mod review;
pub mod support;
pub mod warden;
