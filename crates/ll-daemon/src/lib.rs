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
//! - [`api`] — Socket API v1 dispatch table (T2.3): routes a decoded
//!   `ll_protocol::Envelope` to a typed loom/pane/bay/wait/dispatch/events
//!   handler over [`hub::TopicHub`] plus [`api::ApiState`]'s small in-memory
//!   loom/bay registry.
//! - [`bay_authority`] — loads the vendored `bays/<id>.toml` manifests into
//!   the authoritative `bay_id -> LoomEnvelope` registry [`api::ApiState`]
//!   consults at seat time (HIGH-1 fix: a bay's permission ceiling is never
//!   trusted from caller-supplied wire input).
//! - [`topics`] — the frozen `lattice://` topic registry + the
//!   [`topics::TopicFrame`] wire type (minted by this fiber; every later
//!   fiber consumes it without editing it).
//! - [`hub`] — [`hub::TopicHub`]: latest-wins coalescing + `dropped_frames`
//!   per topic.
//! - [`probes`] — read-only, path-map-aware service health probing (ME
//!   `/api/health`, RM TSV, generic `/health`), honest-degraded classification.
//! - [`publisher`] — the emit-only [`publisher::TerminalSubstrate`] trait +
//!   its Zellij-pipe implementation.
//! - [`readback`] — T3.5: named topic captures (`readback.subscribe`/
//!   `readback.dump`) fed by [`api::ApiState::publish_and_notify`]; a dump
//!   mints a `"readback.seal"` receipt whose evidence is what a downstream
//!   seal check consumes.
//! - [`waits`] — T3.5: event-driven server-side blocking waits
//!   (`wait.pane`/`wait.output`) over a shared `Condvar`/`Mutex` pair —
//!   never a busy-poll; a timed-out wait mints an honest `"wait.timeout"`
//!   receipt rather than swallowing the outcome as an error.
//! - [`socket`] — the UDS protocol door: bind/permissions/stale-socket
//!   recovery + newline-delimited `ll-protocol` envelope/response framing.
//! - [`substrate`] — P5/T5.5: builds the `status.substrate` method's
//!   aggregated `Response` (service-health mirror of the `fleet_vitals`
//!   topic + the four new P5 organs' live presence probes) that
//!   [`api::dispatch`]'s `"status.substrate"` arm serves and `lattice
//!   status --json` mirrors exactly.
//! - [`session_guard`] — the forbidden-session-name guard every
//!   [`publisher::zellij_pipe_argv`] invocation is validated against before
//!   it ever pins a `--session` argument (SHO P2 carry-over).
//! - [`nav`] — T6.2 (`SPEC_p6-nav-and-profiles_LL20260708.md` §1, "the
//!   load-bearing seam"): the daemon action grammar — a typed, closed
//!   `nav::NavAction` allowlist, its `nav::ZellijActionSubstrate` sibling
//!   to [`publisher::ZellijPipeSubstrate`], every real emission gated by
//!   an `ll_comms::dispatch::permit::SendPermit` (ruling-3036), and a
//!   `"nav.breadcrumb"` receipt through the same `ll_core::ReceiptChain`
//!   writer discipline [`readback`]/[`waits`] already establish.
//! - [`persist`] — T8.2 (P8, GATE-LL-8 "REMOTE"): schema-versioned
//!   session-state snapshot/restore (`persist::snapshot`) plus the
//!   read-only, structurally non-mutating watch lane (`persist::watch`).
//!   Own, independent fd-relative I/O (`persist`'s crate-private `fdio`
//!   submodule) — never imports the frozen `ll_memory::fdio` across the
//!   crate boundary.
//! - [`degrade`] — daemon-down behavior: the file-snapshot cache, a
//!   read-only-by-type KV getter, and daemon-presence probing.
//! - [`runtime`] — T2.d: the `lattice-daemon` process itself — binds
//!   `lattice.sock` (via [`socket::bind_secure`]), serves the Socket API v1
//!   dispatch table over an accept loop, runs the honest-degraded probe
//!   sweep against [`probes::SERVICE_PROFILES`], logs every lifecycle line
//!   to a FILE (never inherited stderr — the daemon-stderr-SIGPIPE-death
//!   scar), and shuts down cleanly on SIGTERM/SIGINT (accept loop stops,
//!   socket file unlinked).
//!
//! # B4 lib.rs ownership note (t2.d / t2.5 file-lease split)
//!
//! This fiber (t2.d) is the primary writer of this file for the B4 batch.
//! Its contract asked it to also pre-declare `pub mod mvp;` here for t2.5
//! (the concurrent, disjoint-file fiber authoring `src/mvp.rs` + `tests/
//! mvp_loop.rs`). In practice both fibers landed in the same working tree
//! at close to the same time: `pub mod mvp;` below was added once
//! `src/mvp.rs` itself existed (a `pub mod` declaration without its file
//! breaks the whole crate's build, so the two additions are ordered
//! together regardless of which fiber's diff physically carries the line).
#![forbid(unsafe_code)]

pub(crate) const MAX_RUNTIME_RECEIPTS: usize = 100_000;

pub mod api;
pub mod bay_authority;
pub mod degrade;
pub mod hub;
pub mod mirror;
pub mod mvp;
pub mod nav;
pub mod observe;
pub mod persist;
pub mod probes;
pub mod publisher;
pub mod readback;
pub mod runtime;
pub mod session_guard;
pub mod socket;
pub mod substrate;
pub mod topics;
pub mod waits;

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
