//! `ll-cli` — the lattice front door (clap), human-first output + --json exact protocol mirror (parity-tested). Boundary: no core logic.
//!
//! LL-GENESIS-20260705 · P0. Census: this package is a canonical member of
//! `gates/member-manifest.toml` (GATE-LL-0 byte-match law). Real implementation lands per the
//! fiber ownership map in `DESIGN_P0.md`; module surfaces and boundary laws per
//! `specs/ARCHITECTURE_CRATES.md` sections 1-2 (binding).
//!
//! The bay-manifest schema + validator (T0.5, F6 fiber) lands here at P0 — see [`bay`] and
//! `PHASE-LANDS.md`. The rest of the CLI surface (T2.3): [`client`] (the UDS socket
//! client speaking `ll-protocol` v1 directly, never depending on `ll-daemon`),
//! [`output`] (human-first rendering + the `--json` exact-protocol-mirror), and
//! [`cmd`] (one leaf module per noun; `bin/lattice.rs`'s clap tree delegates to
//! `cmd::<noun>::run`).
#![forbid(unsafe_code)]

pub mod bay;
pub mod client;
pub mod cmd;
pub mod output;
