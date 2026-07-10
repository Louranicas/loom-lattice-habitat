//! Hints Glass — the P6/T6.4 discoverability surface
//! (`SPEC_p6-nav-and-profiles_LL20260708.md` §4, fiber **T6.4**): the
//! Hints Bar ([`bar`]), the per-bay `?` chord cheatsheet overlay
//! ([`overlay`]), and the first-run `lattice up` guided tour ([`tour`]),
//! plus the small injected keymap view-model ([`view`]) all three render
//! from.
//!
//! # T6.4 write lease (this directory)
//!
//! This directory + the one `pub mod hints;` wiring line in
//! `crate::modules` is the entirety of this fiber's `ll-glass` write
//! surface — mirrors the `pattern` (T5.5) / `hermes`+`warden`+`review`
//! (T4.4b/T4.7) per-fiber pattern already established in this crate.
//! Nothing in `command/`, `dev/`, `fleet/`, `hermes/`, `pattern/`,
//! `review/`, `warden/`, `support.rs`, `contract.rs`, or `renderkit/**` is
//! edited by this tree.
//!
//! # Not an ISA-18.2 alarm-table module (a deliberate, documented departure)
//!
//! Every OTHER module in this crate subscribes to exactly one daemon
//! `lattice://` topic and renders a [`crate::contract::ModuleContract`]-
//! gated [`crate::modules::support::ModuleFrame`] (the S1008517
//! one-helper-one-JSON law — see e.g. [`super::pattern::inventory`]). This
//! tree is a different class of Glass surface: discoverability chrome — a
//! resolved keymap rendered as reference text — not a live health/status
//! feed with an ISA-18.2 alarm vocabulary. There is no sensible alarm
//! meaning for "the help overlay is showing," so this tree does not mint a
//! `module.toml`/[`crate::contract::ModuleContract`] at all. It still
//! honors the crate's two hard render-grammar laws by reusing
//! [`crate::renderkit::Color`] (no green) and [`crate::renderkit::
//! Staleness`] (stale forces grey, never masks as its last-known color)
//! directly in [`bar`], plus [`crate::modules::support::truncate_line`]'s
//! line-budget discipline — the same primitives, just composed for
//! reference chrome instead of an alarm rollup.
//!
//! # Injected view-model, not a live `ll-cli` dependency
//!
//! See [`view`]'s own module docs for the crate-DAG boundary law that
//! keeps this tree from depending on `ll_cli::profiles::resolve::
//! ResolvedKeymap` directly.

pub mod bar;
pub mod overlay;
pub mod tour;
pub mod view;
