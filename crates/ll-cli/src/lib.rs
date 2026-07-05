//! `ll-cli` — the lattice front door (clap), human-first output + --json exact protocol mirror (parity-tested). Boundary: no core logic.
//!
//! LL-GENESIS-20260705 · P0. Census: this package is a canonical member of
//! `gates/member-manifest.toml` (GATE-LL-0 byte-match law). Real implementation lands per the
//! fiber ownership map in `DESIGN_P0.md`; module surfaces and boundary laws per
//! `specs/ARCHITECTURE_CRATES.md` sections 1-2 (binding).
//!
//! The bay-manifest schema + validator (T0.5, F6 fiber) lands here at P0 — see [`bay`] and
//! `PHASE-LANDS.md`. The remainder of the `lattice` CLI surface lands P1-P2 (T2.3).
#![forbid(unsafe_code)]

pub mod bay;
