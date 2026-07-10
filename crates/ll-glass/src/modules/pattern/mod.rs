//! Pattern Glass — the fabric pattern-inventory surface (fiber **T5.5**,
//! `P5_OPS_SUBSTRATES_SCHEMATICS_LL20260707.md` §6,
//! `SPEC_p5-ops-resolutions_LL20260707.md` §4: "add `pattern` as a
//! first-class `ll-glass` module honoring the sealed module contract").
//!
//! # T5.5 write lease (this directory)
//!
//! This directory + `pub mod pattern;` in `crate::modules` is the entirety
//! of this half of T5.5's `ll-glass` write surface (mirrors the
//! `hermes`/`warden`/`review` per-module pattern already established in
//! this crate: one `module.toml` fixture under `modules-fixtures/`, one
//! `<name>.rs` render module per glass tile, composed through
//! [`crate::modules::support::build_frame`] — never reimplementing the
//! render kit).
//!
//! # As built (T5.5)
//!
//! One sub-module, [`inventory`] (`lattice://pattern/inventory`): renders
//! `ll-fabric`'s pattern inventory + pin set as plain, already-extracted
//! rows (never a live `ll-fabric` crate dependency — the "one JSON helper"
//! law means this module receives simple caller-supplied data, exactly as
//! [`super::hermes`]/[`super::warden`] receive `ll-comms` shared TYPES, not
//! a live crate call). An unpinned (or drifted) pattern reaching a gate
//! context renders RED (a scanner-defect surface, never a warning); a
//! pattern that has not run within its cadence renders DEGRADED amber,
//! never green (there is no green in [`crate::renderkit::Color`] at all).

pub mod inventory;
