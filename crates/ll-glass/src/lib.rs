//! `ll-glass` — the Glass framework: `module.toml` contract loader
//! ([`contract`]), the pure `state -> frame` render kit ([`renderkit`]), and
//! the shared healthy/degraded/stale/flood fixture harness ([`fixtures`]).
//!
//! LL-GENESIS-20260705 · P1 (T1.2 fiber). Authorities: `DESIGN_P1.md` §2
//! (T1.2 row) + §1 (topic registry, honest-probes law) + §4 (color grammar
//! is fixed and has no green), framework
//! `CODEBASE_DEPLOYMENT_FRAMEWORK_LL20260705.md` §6/§7,
//! `specs/TAB_TOPOLOGY_AND_GLASS.md`, `specs/ARCHITECTURE_CRATES.md` §1-2.
//!
//! # Boundary law
//!
//! This crate owns **no state** and performs **no IO** — every render
//! function is pure: it maps an in-memory state value to an in-memory frame
//! value. Time-derived facts (`age_ms`) are always supplied by the caller
//! (the daemon owns the clock and the socket; `ll-glass` never touches
//! either). This is what lets every acceptance behaviour in this crate be
//! proven with plain fixtures and no host process.
//!
//! # ISA-18.2 discipline
//!
//! Every glass module MUST declare a non-empty alarm table in its
//! `module.toml` ([`contract::ModuleContract`]); rendering an alarm id that
//! is not registered in that table is a defect, not a degraded state, and
//! the render kit refuses it ([`renderkit::RenderError::UnregisteredAlarm`]).
//! The fixed six-color render grammar ([`renderkit::Color`]) deliberately
//! has **no green** — ISA-18.2 management-by-exception paints the healthy
//! state as quiet-dark (`Color::DimWhite`), never as an affirmative color,
//! so "stale never renders green" is a structural invariant of the type,
//! not a runtime check that could be forgotten.
//!
//! # Cross-fiber contract
//!
//! T1.2 freezes this crate's public API at its batch (B1) seal; `glass-spine`
//! (T1.3), the bay glass modules under `src/modules/` (T1.4), and the
//! fleeting-transition counter `src/fleeting.rs` (T1.8) consume it without
//! modifying any file this crate already owns.
#![forbid(unsafe_code)]

pub mod contract;
pub mod fixtures;
pub mod fleeting;
pub mod modules;
pub mod renderkit;
