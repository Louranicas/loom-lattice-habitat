//! Hermes Glass — comms-ladder + bridge-registry rung/breaker health
//! (fiber **T4.4b**, `P4_COMMS_PLANE_SCHEMATICS_LL20260707.md` §5:
//! "Hermes Glass — rung health render (stale NEVER green, ISA-18.2 kit
//! as-built)").
//!
//! # T4.4b write lease (this directory)
//!
//! Empty scaffold (P4 A1 architect pass) — this directory + `pub mod
//! hermes;` in `crate::modules` is the entirety of this half of T4.4b's
//! write surface (mirrors the `command`/`dev`/`fleet` per-module pattern
//! already established in this crate: one `module.toml` fixture under
//! `modules-fixtures/`, one `<name>.rs` render module per glass tile,
//! composed through [`crate::modules::support::build_frame`] — never
//! reimplementing the render kit).
//!
//! Renders from `ll_comms::ladder::rung::Rung` (per-rung health; a stale
//! rung must never render green — the fixed ISA-18.2 color grammar's
//! structural invariant, [`crate::renderkit::Color`], already enforces
//! this at the type level) and `ll_comms::bridges::breaker::BreakerState`
//! (an `Open` breaker's bridge renders degraded, never green). Both types
//! are read-only imports from `ll-comms`'s frozen P4 shared-type files —
//! this module never edits anything under `ll-comms`.
//!
//! # As built (T4.4b)
//!
//! Two disjoint sub-modules, each its own `lattice://` topic (the
//! S1008517 one-helper-one-topic law): [`bridges`] (`lattice://hermes/
//! bridges`, [`ll_comms::bridges::breaker::BreakerState`] +
//! [`ll_comms::bridges::registry::BridgeId`]) and [`rungs`]
//! (`lattice://hermes/rungs`, [`ll_comms::ladder::rung::Rung`]).

pub mod bridges;
pub mod rungs;
