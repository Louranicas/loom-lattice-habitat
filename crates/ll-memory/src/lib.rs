//! `ll-memory` — capsules, metabolize door, vault export, graph drift audit; capsule TTL/decay per R-14. Boundary: no live service control.
//!
//! LL-GENESIS-20260705 · P0 skeleton (T0.1), real implementation pulled
//! forward at **P2 (T2.4)**: [`capsule`] (the [`Capsule`] tamper-evident
//! content-hash-chain type) and [`store`] (the [`CapsuleStore`] on-disk,
//! append-only, restart-surviving persistence layer). Census: this package
//! is a canonical member of `gates/member-manifest.toml` (GATE-LL-0
//! byte-match law); that manifest's `build_phase`/`owns` rows are the
//! authority-copy structural fields and are left untouched by this pulled-
//! forward T2.4 landing (per its own header note: those fields are
//! "UNCHANGED from the authority copy").
//!
//! The single-DOOR admission *policy* built atop [`CapsuleStore`]
//! (`MetabolizeDoor`) deliberately lives one crate over, in `ll-loom`
//! (`ll_loom::metabolize`) — this crate owns capsule *persistence and
//! tamper-evidence*, `ll-loom` owns the *policy* of what may be admitted and
//! why (receipted). That keeps the dependency DAG a straight line
//! (`ll-loom -> ll-memory -> ll-core`, no cycle) and matches
//! `ARCHITECTURE_CRATES.md` §1-2's boundary law for both crates.
//!
//! Remaining P7 (T7.1) surfaces — vault export, graph drift audit, and
//! capsule TTL/confidence-decay (R-14, T2.7) — land per the fiber ownership
//! map in `DESIGN_P0.md`/`DESIGN_P1.md`; module surfaces and boundary laws
//! per `specs/ARCHITECTURE_CRATES.md` sections 1-2 (binding).
#![forbid(unsafe_code)]

pub mod capsule;
pub mod store;

pub use capsule::{Capsule, CapsuleError};
pub use store::{CapsuleStore, StoreError, TamperError};
