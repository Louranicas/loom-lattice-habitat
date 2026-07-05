//! `glass-spine` — Universal Spine WASM zellij plugin (T1.3,
//! `DESIGN_P1.md` §2 row).
//!
//! LL-GENESIS-20260705 · P1 (T1.3, B2 batch). Canonical member of
//! `gates/member-manifest.toml` (GATE-LL-0 byte-match law). Per the
//! zellij-tile plugin convention (`DESIGN_P0.md` §1) this package compiles
//! as a BIN target for `wasm32-wasip1` — `cdylib` is not used. Every item
//! that touches `zellij_tile` is cfg-gated to `target_arch = "wasm32"`
//! (`zellij-tile` itself is a `wasm32`-only dependency, see `Cargo.toml`),
//! so this file stays a genuinely host-buildable stub on every other
//! target, and the wasm-only half is exercised only at the attended
//! burn-in bring-up (`DESIGN_P1.md` §5) — no fiber and no test in this
//! crate ever drives a live Zellij session.
//!
//! All render/protocol logic actually worth unit-testing lives in the
//! `glass_spine` library crate (`src/lib.rs`): [`glass_spine::wire`]
//! decodes the `lattice://spine` topic frame, [`glass_spine::tracker`]
//! tracks staleness across ticks, and [`glass_spine::text`] formats the
//! rendered frame. This binary is intentionally thin glue over that
//! library plus the `zellij_tile::ZellijPlugin` callbacks.
//!
//! `zellij_tile::register_plugin!` (a declarative `macro_rules!`, not an
//! attribute macro) expands to undocumented `#[no_mangle]` FFI entry points
//! (`load`/`update`/`pipe`/`render`/`plugin_version`/`main`) at its
//! invocation site below — confirmed empirically (the `spike/plugin`
//! precedent's own doc comment records the same finding): an
//! `#[allow(missing_docs)]` placed directly on the macro invocation is
//! reported as an unused attribute, because outer attributes on a macro
//! invocation item are not threaded into its expansion. `missing_docs` is
//! therefore relaxed **only on the `wasm32` target**, where that expansion
//! actually happens; the host build (where the invocation is cfg-stripped
//! away entirely) keeps the workspace's full `missing_docs = "deny"` wall,
//! and every item this crate itself declares below still carries a doc
//! comment on both targets.
#![forbid(unsafe_code)]
#![cfg_attr(target_arch = "wasm32", allow(missing_docs))]

/// The plugin's own re-arm interval for [`zellij_tile::shim::set_timeout`],
/// in seconds. Re-armed on every `Timer` event (spike precedent) so the
/// tracker's tick count advances at a steady, known cadence even when no
/// `lattice://spine` frame is arriving.
#[cfg(target_arch = "wasm32")]
const TICK_SECONDS: f64 = 1.0;

/// [`TICK_SECONDS`] expressed in milliseconds, fed to
/// [`glass_spine::tracker::SpineTracker::new`] so its staleness math is
/// expressed in the same units the honest-probes law uses.
#[cfg(target_arch = "wasm32")]
const TICK_MS: u64 = 1000;

#[cfg(target_arch = "wasm32")]
use std::collections::BTreeMap;

#[cfg(target_arch = "wasm32")]
use zellij_tile::prelude::*;

#[cfg(target_arch = "wasm32")]
use glass_spine::text::format_spine_frame;
#[cfg(target_arch = "wasm32")]
use glass_spine::tracker::SpineTracker;
#[cfg(target_arch = "wasm32")]
use glass_spine::wire::{parse_spine_event, SPINE_PIPE_NAME};

/// The Universal Spine plugin's mutable state: a lazily-built
/// [`SpineTracker`] (built once [`TICK_MS`] is known, on the first
/// `load()`), the plugin's own tick counter, and whether the `Read CLI
/// Pipes` permission request was granted.
#[cfg(target_arch = "wasm32")]
#[derive(Default)]
pub struct SpineState {
    tracker: Option<SpineTracker>,
    tick: u64,
    permission_granted: bool,
}

#[cfg(target_arch = "wasm32")]
impl SpineState {
    /// Returns the tracker, building it on first use.
    fn tracker(&mut self) -> &mut SpineTracker {
        self.tracker.get_or_insert_with(|| SpineTracker::new(TICK_MS))
    }
}

#[cfg(target_arch = "wasm32")]
register_plugin!(SpineState);

#[cfg(target_arch = "wasm32")]
impl ZellijPlugin for SpineState {
    fn load(&mut self, _configuration: BTreeMap<String, String>) {
        // Least-privilege: glass-spine only ever *receives* daemon-pushed
        // frames over a Zellij pipe (spike truth (c): the daemon reaches
        // the plugin via a `run_command`-class channel on its own side;
        // this plugin never shells out or calls `run_command` itself, so
        // it requests nothing beyond the ability to read that pipe.
        request_permission(&[PermissionType::ReadCliPipes]);
        subscribe(&[
            EventType::Timer,
            EventType::Key,
            EventType::RunCommandResult,
            EventType::PermissionRequestResult,
        ]);
        set_timeout(TICK_SECONDS);
    }

    fn update(&mut self, event: Event) -> bool {
        match event {
            Event::PermissionRequestResult(status) => {
                self.permission_granted = matches!(status, PermissionStatus::Granted);
                true
            }
            Event::Timer(_) => {
                self.tick += 1;
                set_timeout(TICK_SECONDS);
                // Re-render on every tick: staleness is time-derived, so
                // the Spine's rendered DAEMON DOWN banner must be able to
                // appear even with no new frame arriving at all.
                true
            }
            Event::Key(key) => {
                // The only keyboard affordance the Universal Spine itself
                // owns at P1 is the contextual `?` overlay hint
                // (`DESIGN_P1.md` §4); drill/navigation chords belong to
                // the navigator (T1.6), not this module.
                matches!(key.bare_key, BareKey::Char('?'))
            }
            // `RunCommandResult` is subscribed only for parity with the
            // habitat-plugin precedent — glass-spine never calls
            // `run_command` itself (no HTTP, no shell-out, per this
            // fiber's contract) and does not expect to receive one; every
            // other event (incl. `RunCommandResult`) is an explicit no-op
            // rather than a silent drop.
            _ => false,
        }
    }

    fn pipe(&mut self, pipe_message: PipeMessage) -> bool {
        if pipe_message.name != SPINE_PIPE_NAME {
            return false;
        }
        let Some(payload) = pipe_message.payload.as_deref() else {
            return false;
        };
        match parse_spine_event(payload) {
            Ok(frame) => {
                let tick = self.tick;
                self.tracker().record(frame, tick)
            }
            // A malformed frame must not crash the plugin or silently
            // freeze the display in a stale-looking healthy state; leaving
            // the tracker's own staleness clock running is the honest
            // response — a run of malformed frames will age out to
            // DAEMON DOWN exactly like a silent daemon would.
            Err(_) => false,
        }
    }

    fn render(&mut self, _rows: usize, cols: usize) {
        let now_tick = self.tick;
        let frame = self.tracker().render(now_tick);
        for line in format_spine_frame(&frame, cols) {
            println!("{line}");
        }
    }
}

/// Host stub entry point (non-`wasm32`): the real implementation is the
/// `wasm32-wasip1` `ZellijPlugin` above (cfg-gated out on this target);
/// there is nothing to run on the host.
#[cfg(not(target_arch = "wasm32"))]
fn main() {
    eprintln!(
        "glass-spine: Universal Spine wasm32-wasip1 Zellij plugin; nothing to run on host \
         (build with `cargo build -p glass-spine --target wasm32-wasip1`)"
    );
}
