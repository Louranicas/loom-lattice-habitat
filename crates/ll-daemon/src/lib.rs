//! `ll-daemon` — state owner: UDS socket server (lattice.sock 0600), event hub, topic aggregation (one-helper-one-JSON), Zellij adapter behind the `TerminalSubstrate` trait, scheduler. Boundary: no rendering.
//!
//! LL-GENESIS-20260705 · P0 skeleton (T0.1). Census: this package is a
//! canonical member of `gates/member-manifest.toml` (GATE-LL-0 byte-match
//! law). Real implementation lands per the fiber ownership map in
//! `DESIGN_P0.md`; module surfaces and boundary laws per
//! `specs/ARCHITECTURE_CRATES.md` sections 1-2 (binding).
#![forbid(unsafe_code)]
