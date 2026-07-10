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
//! Both are DEFAULT-OFF: nothing in the production runtime constructs a
//! sink or binds the observer socket yet. Staged enablement (config knob,
//! runtime wiring, disconnected-runtime review) is Wave 7 — per the wave
//! discipline, this wave proves failure isolation, permissions, and limits
//! under test, with production behavior byte-identical.

pub mod sink;
pub mod socket;

pub use sink::{JsonlSink, SinkError, SinkWrite, ACTIVE_FILE_NAME};
pub use socket::{observe_socket_path, ObserveServer, MAX_ACTIVE_CLIENTS, MAX_REQUEST_BYTES, OBSERVE_SOCKET_FILE_NAME};
