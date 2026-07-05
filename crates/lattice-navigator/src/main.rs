//! `lattice-navigator` — Sidebar/Navigator rail WASM zellij plugin in the side slot; renders the `ll-navigator` model; topic `lattice://navigator`.
//!
//! LL-GENESIS-20260705 · P0 skeleton (T0.1). Canonical member of
//! `gates/member-manifest.toml` (GATE-LL-0 byte-match law). This is a
//! Zellij WASM plugin package: per the zellij-tile plugin convention the
//! plugin compiles as a BIN target for `wasm32-wasip1` (zellij-tile's
//! `register_plugin!` supplies the runtime entry at P1). The cfg-gated
//! stub below keeps the workspace building on the host until P1 lands.
#![forbid(unsafe_code)]

/// Host stub entry point (P0 skeleton).
///
/// On `wasm32` the P1 implementation replaces this with
/// `zellij_tile::register_plugin!` (tile 0.43.1 pinned); on the host this
/// package has nothing to run and says so honestly.
#[cfg(not(target_arch = "wasm32"))]
fn main() {
    eprintln!(
        "lattice-navigator: P0 skeleton stub - this package becomes a wasm32-wasip1 \
         Zellij plugin at P1 (see PHASE-LANDS.md); nothing to run on host"
    );
}

/// WASM stub entry point (P0 skeleton; replaced by `register_plugin!` at P1).
#[cfg(target_arch = "wasm32")]
fn main() {}
