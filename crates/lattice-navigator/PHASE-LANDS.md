# PHASE-LANDS — `lattice-navigator`

**Real implementation lands: P1 (T1.6, appended by R-3): Sidebar/Navigator rail WASM plugin in the side slot (zellij-tile 0.43.1 pinned, wasm32-wasip1); renders the ll-navigator model; topic lattice://navigator. Until then this package is a host-buildable stub so the workspace compiles without the wasm target.**

Pre-declared workspace member (member-manifest.toml scaffold-vs-build
semantics, the GAP-1 cure): scaffolded at P0/T0.1 so the GATE-LL-0
byte-exact member census holds from genesis on; `build_phase` = **P1**.

Until its phase lands this crate stays `#![forbid(unsafe_code)]` +
workspace-lint-clean. The >=50-meaningful-tests rule binds at its build
phase (P0-implemented crates only, per the LL-GENESIS members law).
