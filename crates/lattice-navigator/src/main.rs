//! `lattice-navigator` — Sidebar/Navigator rail WASM zellij plugin (T1.6,
//! `DESIGN_P1.md` §2 row).
//!
//! LL-GENESIS-20260705 · P1 (T1.6, B3 batch). Canonical member of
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
//! # Spike truth (b) — structural compliance
//!
//! Programmatic focus/tab-switch from plugins is **not honored** by the
//! substrate (receipt `GATE-LL-SPIKE-b`). This plugin never calls (and has
//! no host action available to call) `switch_tab_to`/`focus_*`: `j`/`k`
//! move an in-plugin cursor, `Enter` renders a [`ll_navigator::drill`] chord
//! hint as plain text, and the actual navigation is a host keybind the
//! *operator* executes — the keyboard-fallback grammar (`DESIGN_P1.md` §4)
//! is the acceptance path, not a plugin-driven jump.
//!
//! All render/protocol logic actually worth unit-testing lives in the
//! `lattice_navigator` library crate (`src/lib.rs`): [`lattice_navigator::tracker`]
//! tracks staleness across ticks, and [`lattice_navigator::text`] formats the
//! rendered Sidebar lines. This binary is intentionally thin glue over that
//! library plus the `zellij_tile::ZellijPlugin` callbacks.
#![forbid(unsafe_code)]
#![cfg_attr(target_arch = "wasm32", allow(missing_docs))]

/// The plugin's own re-arm interval for [`zellij_tile::shim::set_timeout`],
/// in seconds. Re-armed on every `Timer` event (`glass-spine` precedent) so
/// the tracker's tick count advances at a steady, known cadence even when
/// no `lattice://navigator` frame is arriving.
#[cfg(target_arch = "wasm32")]
const TICK_SECONDS: f64 = 1.0;

/// [`TICK_SECONDS`] expressed in milliseconds, fed to
/// [`lattice_navigator::tracker::NavigatorTracker::new`] so its staleness
/// math is expressed in the same units the honest-probes law uses.
#[cfg(target_arch = "wasm32")]
const TICK_MS: u64 = 1000;

#[cfg(target_arch = "wasm32")]
use std::collections::BTreeMap;

#[cfg(target_arch = "wasm32")]
use zellij_tile::prelude::*;

#[cfg(target_arch = "wasm32")]
use ll_navigator::chips::FilterChip;
#[cfg(target_arch = "wasm32")]
use ll_navigator::drill::{clamp_cursor, resolve_drill_target, total_row_count, RowAction};
#[cfg(target_arch = "wasm32")]
use lattice_navigator::text::{render_navigator_lines, truncate_to_width};
#[cfg(target_arch = "wasm32")]
use lattice_navigator::tracker::NavigatorTracker;
#[cfg(target_arch = "wasm32")]
use ll_navigator::topic::{parse_navigator_event, NAVIGATOR_PIPE_NAME};

/// The Sidebar plugin's mutable state: a lazily-built
/// [`NavigatorTracker`] (built once [`TICK_MS`] is known, on the first
/// `load()`), the plugin's own tick counter, the `j`/`k` row cursor, the
/// active [`FilterChip`], whether the `Read CLI Pipes` permission request
/// was granted, and the last rendered drill/action hint text (if any).
#[cfg(target_arch = "wasm32")]
#[derive(Default)]
pub struct SidebarState {
    tracker: Option<NavigatorTracker>,
    tick: u64,
    cursor: usize,
    chip: FilterChip,
    permission_granted: bool,
    hint: Option<String>,
}

#[cfg(target_arch = "wasm32")]
impl SidebarState {
    /// Returns the tracker, building it on first use.
    fn tracker(&mut self) -> &mut NavigatorTracker {
        self.tracker.get_or_insert_with(|| NavigatorTracker::new(TICK_MS))
    }

    /// Moves the row cursor down one row, re-clamping against the current
    /// (BAYS + `chip`-filtered LOOMS) row count.
    fn move_cursor_down(&mut self) {
        let total = self.total_rows();
        self.cursor = clamp_cursor(self.cursor.saturating_add(1), total);
    }

    /// Moves the row cursor up one row, re-clamping against the current row
    /// count.
    fn move_cursor_up(&mut self) {
        let total = self.total_rows();
        self.cursor = clamp_cursor(self.cursor.saturating_sub(1), total);
    }

    /// Cycles the active filter chip (`f`, `DESIGN_P1.md` §4) and
    /// re-clamps the cursor against the newly (possibly smaller) filtered
    /// row count.
    fn cycle_filter(&mut self) {
        self.chip = self.chip.cycle_next();
        let total = self.total_rows();
        self.cursor = clamp_cursor(self.cursor, total);
    }

    /// Returns the combined BAYS-then-filtered-LOOMS row count for the
    /// tracker's current snapshot and active chip.
    fn total_rows(&mut self) -> usize {
        let bays = self.tracker().effective_bays();
        let looms = self.tracker().effective_looms();
        total_row_count(&bays, &looms, self.chip)
    }

    /// Renders the row currently under the cursor's keyboard-fallback
    /// drill hint into `self.hint` (spike truth (b): this **never** calls a
    /// host focus/switch action — it only computes display text).
    fn drill_current_row(&mut self) {
        let bays = self.tracker().effective_bays();
        let looms = self.tracker().effective_looms();
        self.hint = resolve_drill_target(&bays, &looms, self.chip, self.cursor)
            .and_then(|target| target.hint())
            .map(|hint| hint.rendered);
    }

    /// Handles a reserved second-key row action (`r`/`s`/`R`/`a`). Every
    /// action is a **disabled stub** at P1 (`DESIGN_P1.md` §4: "P1 renders
    /// as disabled stubs (engine lands P2/P3)") — this only sets an
    /// informational hint, it never dispatches anything.
    fn note_disabled_row_action(&mut self, action: RowAction) {
        self.hint = Some(format!("{} (disabled until P2/P3)", action.label()));
    }
}

#[cfg(target_arch = "wasm32")]
register_plugin!(SidebarState);

#[cfg(target_arch = "wasm32")]
impl ZellijPlugin for SidebarState {
    fn load(&mut self, _configuration: BTreeMap<String, String>) {
        // Least-privilege: lattice-navigator only ever *receives*
        // daemon-pushed frames over a Zellij pipe (spike truth (c): the
        // daemon reaches the plugin via a `run_command`-class channel on
        // its own side; this plugin never shells out or calls
        // `run_command` itself, so it requests nothing beyond the ability
        // to read that pipe.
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
                // the rail's staleness banner must be able to appear even
                // with no new frame arriving at all.
                true
            }
            Event::Key(key) => self.handle_key(key.bare_key),
            // `RunCommandResult` is subscribed only for parity with the
            // `glass-spine`/habitat-plugin precedent — this plugin never
            // calls `run_command` itself and does not expect to receive
            // one; every other event (incl. `RunCommandResult`) is an
            // explicit no-op rather than a silent drop.
            _ => false,
        }
    }

    fn pipe(&mut self, pipe_message: PipeMessage) -> bool {
        if pipe_message.name != NAVIGATOR_PIPE_NAME {
            return false;
        }
        let Some(payload) = pipe_message.payload.as_deref() else {
            return false;
        };
        match parse_navigator_event(payload) {
            Ok(frame) => {
                let tick = self.tick;
                let accepted = self.tracker().record(frame, tick);
                if accepted {
                    let total = self.total_rows();
                    self.cursor = clamp_cursor(self.cursor, total);
                }
                accepted
            }
            // A malformed frame must not crash the plugin or silently
            // freeze the display in a stale-looking healthy state; leaving
            // the tracker's own staleness clock running is the honest
            // response — a run of malformed frames will age out to the
            // staleness banner exactly like a silent daemon would.
            Err(_) => false,
        }
    }

    fn render(&mut self, _rows: usize, cols: usize) {
        let now_tick = self.tick;
        let stale = self.tracker().is_stale(now_tick);
        let stale_seconds = if stale { Some(self.tracker().stale_seconds(now_tick)) } else { None };
        let bays = self.tracker().effective_bays();
        let looms = self.tracker().effective_looms();
        // The last frame's own reported topic-delivery state: a fresh frame
        // can itself report Degraded/Down/Stale, and dropping that report
        // would leave the rail rendering healthy against the daemon's own
        // word until the local staleness clock aged out (LLBUG-029).
        let reported_state = self.tracker().last_frame().map(|frame| frame.topic_state);
        let mut lines =
            render_navigator_lines(&bays, &looms, self.chip, self.cursor, stale_seconds, reported_state);
        if let Some(hint) = &self.hint {
            lines.push(hint.clone());
        }
        for line in lines {
            println!("{}", truncate_to_width(&line, cols));
        }
    }
}

#[cfg(target_arch = "wasm32")]
impl SidebarState {
    /// Dispatches one `Key` event's `bare_key` to the Sidebar's plugin-local
    /// key grammar (`DESIGN_P1.md` §4: `j`/`k` cursor, `f` filter cycle,
    /// row `Enter` drill, second-key row actions, `?` help). Returns
    /// whether the plugin's display changed and needs a re-render.
    fn handle_key(&mut self, bare_key: BareKey) -> bool {
        match bare_key {
            BareKey::Char('j') => {
                self.move_cursor_down();
                true
            }
            BareKey::Char('k') => {
                self.move_cursor_up();
                true
            }
            BareKey::Char('f') => {
                self.cycle_filter();
                true
            }
            BareKey::Enter => {
                self.drill_current_row();
                true
            }
            BareKey::Char(c) => {
                if let Some(action) = RowAction::parse_key(c) {
                    self.note_disabled_row_action(action);
                    true
                } else if c == '?' {
                    self.hint = Some("j/k move · f filter · Enter drill · r/s/R/a (P2) · ? help".to_owned());
                    true
                } else {
                    false
                }
            }
            _ => false,
        }
    }
}

/// Host stub entry point (non-`wasm32`): the real implementation is the
/// `wasm32-wasip1` `ZellijPlugin` above (cfg-gated out on this target);
/// there is nothing to run on the host.
#[cfg(not(target_arch = "wasm32"))]
fn main() {
    eprintln!(
        "lattice-navigator: Sidebar/Navigator rail wasm32-wasip1 Zellij plugin; nothing to run \
         on host (build with `cargo build -p lattice-navigator --target wasm32-wasip1`)"
    );
}
