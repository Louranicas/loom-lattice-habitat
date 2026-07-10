//! OBS Wave 5 — the macro scale of the observability plane (`SPEC §8`,
//! `§12`; rollout `§18` row 5): local JSONL sink + read-only observer UDS.
//!
//! Waves 0–4 built the substrate (`ll-observe`: schema, privacy, bounded
//! bus, single-owner aggregator) and wired the per-phase tap seams
//! (`TopicHub`, api dispatch, waits, readback, agent classify). This module
//! is where observations finally LEAVE the process — and only here:
//!
//! - [`sink::JsonlSink`] — fd-relative, append-only, bounded-rotation
//!   structured log (one JSON object per line, `OBS-LOG-001`).
//! - [`socket::ObserveServer`] — `lattice-observe.sock`, a SEPARATE
//!   listener from the control socket with a closed read-only method
//!   allowlist (`OBS-UDS-008`/`011`).
//!
//! Plus the Wave-7 assembly:
//!
//! - [`plane::ObservePlaneHandle`] — the whole plane as one unit (bus →
//!   aggregator thread → sink + snapshot cell → observer socket), started
//!   by the runtime only when `DaemonConfig::observe` is `Some`.
//!
//! DEFAULT-OFF law: absent the explicit opt-in (`LATTICE_OBSERVE=1` at the
//! binary, `with_observe(..)` on the config) nothing here runs and
//! production behavior is byte-identical — pinned by
//! `runtime::tests::observe_default_off_binds_no_observer_socket` and the
//! Waves 2–4 off/on equivalence suites.

pub mod plane;
pub mod sink;
pub mod socket;

pub use plane::{ObserveConfig, ObservePlaneHandle, PlaneError};
pub use sink::{JsonlSink, SinkError, SinkWrite, ACTIVE_FILE_NAME};
pub use socket::{observe_socket_path, ObserveServer, MAX_ACTIVE_CLIENTS, MAX_REQUEST_BYTES, OBSERVE_SOCKET_FILE_NAME};
