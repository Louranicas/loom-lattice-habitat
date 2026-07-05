//! `glass-spine` — the Universal Spine WASM zellij plugin (T1.3,
//! `DESIGN_P1.md` §2 row). The plugin binary itself (`src/main.rs`) is a
//! thin, cfg-gated shim: every piece of behaviour that can be exercised
//! without a live Zellij/WASM host lives in this library instead, per this
//! fiber's contract ("host-side logic tests … put render/protocol logic in
//! testable non-wasm-gated modules").
//!
//! # Module map
//!
//! - [`wire`] — decodes the `lattice://spine` topic frame (the *one* topic
//!   this module is the sole consumer of, `DESIGN_P1.md` §1 one-helper-
//!   one-JSON law) from the raw JSON string the daemon pushes over the
//!   `glass-spine` Zellij pipe.
//! - [`tracker`] — [`tracker::SpineTracker`]: local staleness bookkeeping
//!   across the plugin's own `Timer` ticks, so a daemon that dies
//!   mid-flight still renders an honest `DAEMON DOWN` even though no wire
//!   message can say so (`DESIGN_P1.md` §5 criterion 6, the degradation
//!   drill).
//! - [`text`] — pure formatting of a rendered
//!   [`ll_glass::renderkit::SpineFrame`] into display-ready, ANSI-painted
//!   lines for the plugin's `render()` callback.
//!
//! # Boundary law
//!
//! This crate performs no IO of its own (`ll-glass`'s pure `state -> frame`
//! discipline extends to this consumer): every function here is a pure
//! transformation over its inputs, with every time-derived value (`now_tick`)
//! supplied by the caller. The one place IO happens at all is
//! `src/main.rs`'s `wasm32`-only `ZellijPlugin` implementation, which lives
//! outside this library and is therefore only exercised at the attended
//! burn-in bring-up (`DESIGN_P1.md` §5) — exactly the seam the LL-GENESIS
//! build law expects ("no fiber drives a live Zellij session").
#![forbid(unsafe_code)]

pub mod text;
pub mod tracker;
pub mod wire;
