//! The P6/T6.1 keymap registry SSOT (`SPEC_p6-nav-and-profiles_LL20260708.md`
//! §2, P6-N4): **the authoritative keymap model lives here, in `ll-cli`, not
//! in `ll-navigator`** (which is a frozen `B3` *render*-model, not a keymap
//! authority — `ll-navigator/src/lib.rs:19`). This module owns the closed
//! [`action::Action`] vocabulary, the single-combo [`chord::Chord`] shape,
//! five embedded-as-data keymap [`pack::Pack`]s
//! (`lattice-gold`/`zellij-native`/`tmux-compat`/`vim-first`/`mouse-first`),
//! small per-editor default-chord tables ([`editor`]), env/config
//! precedence resolution into one [`resolve::ResolvedKeymap`]
//! (`lattice profile detect`), exact-chord conflict diffing
//! ([`conflict::find_conflicts`], `lattice keymap conflicts`), and the
//! apply/revert local-file store with captured prior state
//! ([`store`], `lattice keymap apply`/`revert`).
//!
//! # Boundary (P6-N1/P6-N4 — DECISION 1/2, `SPEC` §1.1/§2)
//!
//! This module is a pure, in-memory data-and-resolution model plus a small
//! local-file store under `.lattice/keymap/` (the same fixed,
//! `base_dir`-relative-never-global-`chdir` convention `cmd::fabric`
//! already established for `.lattice/fabric/patterns`). It never touches
//! the daemon socket, never shells out, and never depends on
//! `ll-navigator` — `ll-navigator` stays frozen at B3 and may later READ a
//! [`resolve::ResolvedKeymap`] as a reference (a later fiber's wiring, not
//! this one's). The daemon's `SendPermit`-gated nav action grammar (P6-N2,
//! T6.2) is a *separate* seam this module does not build or call.
//!
//! # Study-only exemplar (G6 clean-room)
//!
//! The typed-action-allowlist shape and "packs as data" table shape were
//! studied (never copied, never opened for Herdr) against the public,
//! MIT-licensed Zellij `zellij-utils/src/input/{actions,keybinds}.rs` — see
//! `EXEMPLAR_POINTERS_LL20260707.md`. Every type and every pack/editor
//! table below is this fiber's own, independent design.

pub mod action;
pub mod chord;
pub mod conflict;
pub mod editor;
pub mod error;
pub mod pack;
pub mod resolve;
pub mod store;

pub use action::Action;
pub use chord::{Chord, Modifiers};
pub use conflict::{find_conflicts, Conflict};
pub use editor::Editor;
pub use error::ProfileError;
pub use pack::{Pack, PackId};
pub use resolve::{resolve, EnvReader, RealEnv, ResolutionSource, ResolvedKeymap};
