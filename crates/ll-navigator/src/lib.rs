//! `ll-navigator` — the Lattice Sidebar / Navigator rail render-model (F1,
//! `DESIGN_P1.md` T1.6, closes GAP-2):
//! `CODEBASE_DEPLOYMENT_FRAMEWORK_LL20260705.md` §7 assimilates Herdr's
//! left-column sidebar (screenshot-verified public UI: `spaces` top /
//! `agents` bottom, status dots, `state·actuator` lines, `all` filter,
//! click-to-focus) into the lattice-wide *where-and-who* Navigator rail,
//! complementing Glass's *how-healthy* telemetry.
//!
//! # Module map
//!
//! - [`sections`] — the BAYS and LOOMS sections: [`sections::AttentionClass`]
//!   (the fixed six-glyph vocabulary), [`sections::rollup`] (the
//!   property-tested aggregate-attention rollup law), and the
//!   [`sections::BayRow`]/[`sections::LoomRow`]/[`sections::BaysSection`]/
//!   [`sections::LoomsSection`] data model.
//! - [`chips`] — the LOOMS section's `all|⛔|✋|◐|▶` filter chips.
//! - [`drill`] — keyboard-fallback drill/navigation math (spike truth (b):
//!   plugin-initiated focus/tab-switch is **not honored** by the substrate,
//!   so every "go there" affordance here renders a host keybind chord
//!   instead of performing an action).
//! - [`topic`] — the `lattice://navigator` topic frame shape: the wire
//!   decoder consumed by the `lattice-navigator` WASM plugin.
//!
//! # Boundary law (`DESIGN_P0.md` §1 crate-DAG law)
//!
//! `ll-navigator` depends at most on `ll-core`/`ll-protocol` — it does
//! **not** depend on `ll-glass`. That is why this crate defines its own
//! [`sections::AttentionClass`] glyph vocabulary rather than reusing
//! `ll-glass`'s `Color`/`Staleness` types: the two render-model crates are
//! siblings, not a dependency pair. This crate owns no state and performs
//! no IO — every public function is a pure transform over its inputs.
//!
//! # Cross-fiber contract
//!
//! T1.6 freezes this crate's public API at its batch (B3) seal; the
//! `lattice-navigator` WASM plugin (T1.6, same fiber) is this crate's sole
//! consumer, per the crate-DAG law ("WASM pkgs depend ONLY on their
//! render-model crate + zellij-tile").
#![forbid(unsafe_code)]

pub mod chips;
pub mod drill;
pub mod sections;
pub mod topic;
