//! `ll-comms` — blackboard (migrations = schema truth), dispatch queue + readback-seal, attention ledger, bridge registry + breaker FSM, comms ladder. Boundary: no terminal emulator internals.
//!
//! LL-GENESIS-20260705 · P0 skeleton (T0.1). Census: this package is a
//! canonical member of `gates/member-manifest.toml` (GATE-LL-0 byte-match
//! law). Real implementation lands per the fiber ownership map in
//! `DESIGN_P0.md`; module surfaces and boundary laws per
//! `specs/ARCHITECTURE_CRATES.md` sections 1-2 (binding).
#![forbid(unsafe_code)]
