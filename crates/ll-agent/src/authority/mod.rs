//! T3.2 — lifecycle-hook authority + fenced-edit integrations installer.
//!
//! Fiber **T3.2** fills [`precedence`], [`fence`], and [`installer`] and
//! re-exports its public surface here. Reads [`crate::manifests`] for the
//! detection fallback; adds no type the other fibers must import.
//!
//! Authority precedence law (see `DESIGN_P3.md` §T3.2): when hook events are
//! ACTIVE (fresh) they are the SOLE state authority; detection manifests
//! (T3.1) are the fallback ONLY when hooks are absent/stale. Real-clock
//! fail-safe: an unreadable clock => treat a hook as stale => fall back
//! (never invent freshness). Fail-closed: missing authority => a typed error,
//! never a green/"proceed".
//!
//! SECURITY (SHO focus, conduction A3): the installer performs FENCED config
//! edits (begin/end marker block + version marker), injects
//! `LATTICE_PANE_ID`/`BAY_ID`/`LOOM_ID` into the hook environment, and MUST:
//! refuse symlinked/unowned config targets, enforce canonical-root
//! containment, restore the pre-install file BYTE-EXACT on uninstall
//! (property-tested), and NEVER execute fetched content. Optional ORAC
//! (`:8133`) hook-event forward is feature-gated config, default OFF,
//! fail-soft.
//!
//! Architect stub (amendment A1): `pub mod` lines pre-wired for compile-at-
//! boundary; T3.2 fills the submodule bodies + re-exports.
//!
//! ## Actuation law (binding, conductor ruling seq 3036, S1009361)
//!
//! [`precedence::is_send_permitted`] is manifest/pane-content classification-
//! grade only: it is never, by itself, an actuation gate. Actuation requires
//! out-of-content [`precedence::AuthoritySource::Hook`] attestation;
//! [`actuation::actuation_send_permitted`] is the sole actuation gate and
//! the mandatory P4-dispatch consumer -- see [`actuation`]'s module docs for
//! the cross-fiber finding (T3.4's adversarial corpus) that this promotion
//! closes.

pub mod actuation;
pub mod fence;
pub mod installer;
pub mod precedence;

pub use actuation::actuation_send_permitted;
pub use fence::{extract, find, insert, remove, FenceMarker};
pub use installer::{
    install, uninstall, HookContext, InstallError, INSTALL_ACTION, LATTICE_BAY_ID_ENV, LATTICE_LOOM_ID_ENV,
    LATTICE_PANE_ID_ENV, UNINSTALL_ACTION,
};
pub use precedence::{is_send_permitted, resolve, AuthoritySource, Decision, HookEvent};
