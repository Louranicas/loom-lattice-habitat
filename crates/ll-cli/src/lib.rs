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
//!
//! P5/T5.5 (`P5_OPS_SUBSTRATES_SCHEMATICS_LL20260707.md` §6): [`timeutil`]
//! (a dependency-free wall-clock RFC 3339 timestamp + receipt-id-charset
//! sanitizer) backs the three new ops-substrate nouns
//! (`cmd::just`/`cmd::runbook`/`cmd::fabric`) and the new `cmd::status`
//! noun's daemon-backed `status.substrate` mirror.
//!
//! P6/T6.1 (`SPEC_p6-nav-and-profiles_LL20260708.md` §2): [`profiles`] (the
//! keymap registry SSOT — five embedded-as-data packs, env/config
//! precedence resolution, exact-chord conflict diffing, and the apply/
//! revert local-file store) backs the new `cmd::profile`/`cmd::keymap`
//! nouns. The authoritative keymap model lives here, in `ll-cli`, never in
//! the frozen `ll-navigator` render-model.
//!
//! P7/T7.1 composition-root landing (W-SHARED, conductor ruling A1, spine
//! seq 3043, P7-4 the Clock seam — `SPEC_p6-p8-completion-and-seal_
//! LL20260707.md` §2): [`clock`] reserves the module this crate's T7.1 wave
//! fills with the real wall-clock `impl Clock` (`capsule_decay.rs:17-19`)
//! injected into `metabolize --re-audit` — this file only declares the
//! module (doc-only skeleton, no API surface yet).
#![forbid(unsafe_code)]

pub mod bay;
pub mod client;
pub mod clock;
pub mod cmd;
pub mod output;
pub mod profiles;
pub mod timeutil;
