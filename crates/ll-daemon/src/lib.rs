//! `ll-daemon` — state owner: UDS socket server (`lattice.sock`, 0600),
//! topic hub (one-helper-one-JSON aggregation), path-map-aware read-only
//! service probes, the Zellij pipe publisher (behind the
//! `TerminalSubstrate` trait), and the daemon-down degradation/snapshot
//! path. Boundary: no rendering — Glass consumes topics, it never talks to
//! a service directly (`ARCHITECTURE_CRATES.md` §2).
//!
//! LL-GENESIS-20260705 · P1 skeleton (T1.1, `DESIGN_P1.md` §2/§3, B1 batch).
//! Census: this package is a canonical member of
//! `gates/member-manifest.toml` (GATE-LL-0 byte-match law).
//!
//! # Module map
//!
//! - [`topics`] — the frozen `lattice://` topic registry + the
//!   [`topics::TopicFrame`] wire type (minted by this fiber; every later
//!   fiber consumes it without editing it).
//! - [`hub`] — [`hub::TopicHub`]: latest-wins coalescing + `dropped_frames`
//!   per topic.
//! - [`probes`] — read-only, path-map-aware service health probing (ME
//!   `/api/health`, RM TSV, generic `/health`), honest-degraded classification.
//! - [`publisher`] — the emit-only [`publisher::TerminalSubstrate`] trait +
//!   its Zellij-pipe implementation.
//! - [`socket`] — the UDS protocol door: bind/permissions/stale-socket
//!   recovery + newline-delimited `ll-protocol` envelope/response framing.
//! - [`degrade`] — daemon-down behavior: the file-snapshot cache, a
//!   read-only-by-type KV getter, and daemon-presence probing.
#![forbid(unsafe_code)]

pub mod degrade;
pub mod hub;
pub mod mirror;
pub mod probes;
pub mod publisher;
pub mod socket;
pub mod topics;

#[cfg(test)]
mod tests {
    use crate::hub::TopicHub;
    use crate::publisher::{RecordingSubstrate, TerminalSubstrate};
    use crate::topics::{find_topic, FrameState};
    use serde_json::json;

    /// A crate-level smoke test exercising the seam between `topics`,
    /// `hub`, and `publisher`: publish a frame, drain it from the hub, and
    /// push it through a recording substrate — the same path the real
    /// probe-loop -> hub -> publisher pipeline will take once wired.
    #[test]
    fn publish_drain_and_emit_pipeline_round_trips_end_to_end() {
        assert!(find_topic("lattice://spine").is_some());
        let hub = TopicHub::new();
        hub.publish("lattice://spine", FrameState::Live, json!({"r": 0.9}))
            .expect("spine is a valid, active topic");
        let frame = hub.drain("lattice://spine").expect("a frame is pending");
        let substrate = RecordingSubstrate::new();
        substrate.emit(&frame).expect("recording substrate never fails");
        assert_eq!(substrate.emitted_count(), 1);
        assert_eq!(substrate.emitted()[0].topic, "lattice://spine");
    }
}
