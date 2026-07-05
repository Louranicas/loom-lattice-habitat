//! `lattice-navigator` — the Sidebar/Navigator rail WASM zellij plugin
//! (T1.6, `DESIGN_P1.md` §2 row). The plugin binary itself (`src/main.rs`)
//! is a thin, cfg-gated shim: every piece of behaviour that can be
//! exercised without a live Zellij/WASM host lives in this library instead
//! (`glass-spine` precedent: "put render/protocol logic in testable
//! non-wasm-gated modules").
//!
//! # Module map
//!
//! - [`tracker`] — [`tracker::NavigatorTracker`]: local staleness
//!   bookkeeping across the plugin's own `Timer` ticks, so a daemon that
//!   dies mid-flight still renders an honest staleness banner even though
//!   no wire message can say so.
//! - [`text`] — pure formatting of the [`ll_navigator::sections::BaysSection`]/
//!   [`ll_navigator::sections::LoomsSection`] model into display-ready
//!   Sidebar lines for the plugin's `render()` callback.
//!
//! # Boundary law
//!
//! This crate performs no IO of its own: every function here is a pure
//! transformation over its inputs, with every time-derived value
//! (`now_tick`) supplied by the caller. The one place IO happens at all is
//! `src/main.rs`'s `wasm32`-only `ZellijPlugin` implementation, which lives
//! outside this library and is therefore only exercised at the attended
//! burn-in bring-up (`DESIGN_P1.md` §5) — no fiber and no test in this
//! crate ever drives a live Zellij session.
#![forbid(unsafe_code)]

pub mod text;
pub mod tracker;
