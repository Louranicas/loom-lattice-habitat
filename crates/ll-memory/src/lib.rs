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
//! Capsule TTL/confidence-decay (R-14, T2.7) is `ll-loom`'s
//! `capsule_decay` module (same "this crate stores, the crate above
//! decides" split as [`crate::capsule::CapsuleAuthority`]'s own docs
//! describe).
//!
//! **P7 (T7.1)**, `SPEC_p6-p8-completion-and-seal_LL20260707.md` §2
//! (P7-2/P7-6): [`recall`] (a std-only, offline inverted-token content
//! index over [`CapsuleStore`]'s capsules — [`recall::recall`]'s ranked,
//! AND-match search, and [`recall::remember`]'s thin
//! `expected_next_prev_hash`-then-`chained` wrapper closing the naive-
//! genesis-on-a-non-empty-store `ChainMismatch` trap) and [`graph`] (vault-
//! style markdown export of the capsule chain with bidirectional prev/next
//! links, plus a staleness/reciprocity audit over an already-exported
//! vault — the NA-1 metabolism gate `graph audit --fail-on-stale` backs).
#![forbid(unsafe_code)]

pub mod capsule;
mod fdio;
pub mod graph;
pub mod recall;
pub mod store;

pub use capsule::{Capsule, CapsuleError};
pub use store::{CapsuleStore, StoreError, TamperError};
