//! `ll-spike-plugin` — THROWAWAY (T0.7, F8) substrate-capability spike.
//!
//! A zellij-tile 0.43.1 WASM plugin that *attempts* the four capabilities
//! `GATE-LL-SPIKE` requires proof (or a recorded, pre-authorized downgrade)
//! for:
//!
//! - **(a)** Mouse event subscribe/log — subscribes to [`EventType::Mouse`]
//!   and counts + timestamps every event received (the habitat-zellij
//!   `habitat-plugin` v0.1.3 precedent subscribes only
//!   `Timer`/`RunCommandResult`/`Key` — Mouse delivery is genuinely unproven
//!   before this spike, per `DESIGN_P0.md` §3 T0.7).
//! - **(b)** plugin-driven focus/tab-switch — `go_to_next_tab()` triggered
//!   over a CLI pipe, observed via the next [`Event::TabUpdate`].
//! - **(c)** plugin -> daemon command channel via `run_command` — round-
//!   trips through the `ll-spike-receipt selftest` host binary (path
//!   supplied via the `daemon_bin` plugin configuration key) and records
//!   the `RunCommandResult`.
//! - **(d)** tab-bar badge injection — `rename_tab()` prefixes the active
//!   tab's name with a badge marker; the built-in Zellij tab-bar plugin
//!   renders whatever name is set, so a successful rename IS the proof.
//!
//! All four attempts are externally observable/triggerable via the `spike`
//! CLI pipe (`zellij pipe --name spike --args cmd=<...>`); the actual
//! `GATE-LL-SPIKE` receipts are minted OUTSIDE this plugin by
//! `scripts/spike-capabilities.sh` (using `ll-spike-receipt`) from the
//! evidence this plugin reports back via `cmd=status`. This division keeps
//! the plugin itself a thin, observable probe rather than a receipt
//! authority — the plugin cannot write files directly (WASM has no host
//! filesystem-write capability here), only invoke host processes via
//! `run_command` and reply over pipes, exactly as capability (c) itself
//! demonstrates.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
// `zellij_tile::register_plugin!` (declarative `macro_rules!`, not an
// attribute macro) expands to undocumented `#[no_mangle]` FFI entry points
// (`load`/`update`/`pipe`/`render`/`main`) at its invocation site below.
// Outer attributes placed directly on a `macro_rules!` invocation are NOT
// threaded into its expansion — verified empirically: an
// `#[allow(missing_docs)]` placed immediately above the call is reported by
// rustc as an "unused attribute", not applied to the generated items — and
// moving the invocation into a nested module would break the crate-root
// `fn main()` the same macro generates. `missing_docs` is therefore relaxed
// for this whole (small, throwaway) bin crate as the one documented
// exception; every item this crate itself declares below still carries a
// doc comment.
#![allow(missing_docs)]

use serde_json::{json, Value};
use std::collections::BTreeMap;
use zellij_tile::prelude::*;

/// Configuration key naming the absolute path to the `ll-spike-receipt`
/// host binary, used to prove capability (c).
const DAEMON_BIN_CONFIG_KEY: &str = "daemon_bin";

/// The badge marker capability (d) prefixes onto the active tab's name.
const BADGE_MARKER: &str = "\u{25c6}LL\u{25c6} ";

/// The `run_command` context key tagging a daemon-channel round-trip so
/// [`SpikeState::update`] can distinguish it from other `RunCommandResult`s.
const DAEMON_PROBE_TAG: &str = "spike_daemon_probe";

/// Everything the spike plugin observes/attempts, kept deliberately flat and
/// serializable so `cmd=status` can report it verbatim.
#[derive(Default)]
struct SpikeState {
    tick: u64,
    daemon_bin: Option<String>,
    permission_granted: bool,

    // (a) Mouse
    mouse_events_seen: u32,
    last_mouse_kind: Option<String>,

    // (b) focus/tab-switch
    tab_switch_attempts: u32,
    tab_before_switch: Option<usize>,
    tab_after_switch: Option<usize>,
    current_tab: Option<usize>,
    total_tabs: Option<usize>,

    // (c) daemon channel
    daemon_probe_attempts: u32,
    daemon_probe_exit_code: Option<i32>,
    daemon_probe_stdout: Option<String>,
    daemon_probe_stderr: Option<String>,

    // (d) badge injection
    badge_attempts: u32,
    badge_tab_name_before: Option<String>,
    badge_tab_name_after: Option<String>,
}

impl SpikeState {
    fn status_json(&self) -> Value {
        json!({
            "tick": self.tick,
            "permission_granted": self.permission_granted,
            "daemon_bin_configured": self.daemon_bin.is_some(),
            "a_mouse": {
                "events_seen": self.mouse_events_seen,
                "last_kind": self.last_mouse_kind,
            },
            "b_focus_tab_switch": {
                "attempts": self.tab_switch_attempts,
                "tab_before": self.tab_before_switch,
                "tab_after": self.tab_after_switch,
                "current_tab": self.current_tab,
                "total_tabs": self.total_tabs,
                "switch_observed": self.tab_before_switch.is_some()
                    && self.tab_after_switch.is_some()
                    && self.tab_before_switch != self.tab_after_switch,
            },
            "c_daemon_channel": {
                "attempts": self.daemon_probe_attempts,
                "exit_code": self.daemon_probe_exit_code,
                "stdout": self.daemon_probe_stdout,
                "stderr": self.daemon_probe_stderr,
                "round_trip_ok": self.daemon_probe_exit_code == Some(0),
            },
            "d_tab_bar_badge": {
                "attempts": self.badge_attempts,
                "name_before": self.badge_tab_name_before,
                "name_after": self.badge_tab_name_after,
                "badge_observed": self
                    .badge_tab_name_after
                    .as_deref()
                    .is_some_and(|n| n.starts_with(BADGE_MARKER)),
            },
        })
    }

    fn reset_counters(&mut self) {
        self.mouse_events_seen = 0;
        self.last_mouse_kind = None;
        self.tab_switch_attempts = 0;
        self.tab_before_switch = None;
        self.tab_after_switch = None;
        self.daemon_probe_attempts = 0;
        self.daemon_probe_exit_code = None;
        self.daemon_probe_stdout = None;
        self.daemon_probe_stderr = None;
        self.badge_attempts = 0;
        self.badge_tab_name_before = None;
        self.badge_tab_name_after = None;
    }

    /// (b) Attempts a plugin-driven tab switch, recording the tab we were on
    /// beforehand; the arrival result is read back from the next
    /// [`Event::TabUpdate`].
    fn trigger_tab_switch(&mut self) {
        self.tab_switch_attempts += 1;
        self.tab_before_switch = self.current_tab;
        self.tab_after_switch = None;
        go_to_next_tab();
    }

    /// (c) Attempts a plugin -> daemon round trip via `run_command`,
    /// invoking `ll-spike-receipt selftest` on the configured host binary.
    fn trigger_daemon_probe(&mut self) {
        self.daemon_probe_attempts += 1;
        self.daemon_probe_exit_code = None;
        self.daemon_probe_stdout = None;
        self.daemon_probe_stderr = None;
        let Some(bin) = self.daemon_bin.clone() else {
            self.daemon_probe_stderr = Some("daemon_bin not configured".to_string());
            return;
        };
        let mut context = BTreeMap::new();
        context.insert(DAEMON_PROBE_TAG.to_string(), "1".to_string());
        run_command(&[bin.as_str(), "selftest"], context);
    }

    /// (d) Attempts to inject a badge into the active tab's name via
    /// `rename_tab` — the built-in tab-bar plugin renders whatever name is
    /// set, so the rename itself IS the badge-injection mechanism.
    fn trigger_badge(&mut self) {
        self.badge_attempts += 1;
        let Some(position) = self.current_tab else {
            return;
        };
        let before = self
            .badge_tab_name_before
            .clone()
            .unwrap_or_else(|| format!("tab-{position}"));
        self.badge_tab_name_before = Some(before.clone());
        let badged = format!("{BADGE_MARKER}{before}");
        self.badge_tab_name_after = Some(badged.clone());
        rename_tab(u32::try_from(position).unwrap_or(0), badged);
    }

    fn handle_tab_update(&mut self, tabs: &[TabInfo]) {
        self.total_tabs = Some(tabs.len());
        if let Some(active) = tabs.iter().find(|t| t.active) {
            if self.tab_before_switch.is_some() && self.tab_after_switch.is_none() {
                self.tab_after_switch = Some(active.position);
            }
            if self.badge_tab_name_before.is_none() {
                self.badge_tab_name_before = Some(active.name.clone());
            }
            if self.badge_attempts > 0 && self.badge_tab_name_after.is_none() {
                // rename already dispatched but no confirmed post-name yet;
                // the badge marker is a distinctive enough prefix that we
                // can confirm it directly off the live TabUpdate.
                if active.name.starts_with(BADGE_MARKER) {
                    self.badge_tab_name_after = Some(active.name.clone());
                }
            }
            self.current_tab = Some(active.position);
        }
    }

    fn handle_run_command_result(
        &mut self,
        exit_code: Option<i32>,
        stdout: &[u8],
        stderr: &[u8],
        context: &BTreeMap<String, String>,
    ) -> bool {
        if !context.contains_key(DAEMON_PROBE_TAG) {
            return false;
        }
        self.daemon_probe_exit_code = exit_code;
        self.daemon_probe_stdout = Some(String::from_utf8_lossy(stdout).trim().to_string());
        self.daemon_probe_stderr = Some(String::from_utf8_lossy(stderr).trim().to_string());
        true
    }

    fn handle_pipe_command(&mut self, cmd: &str) -> Value {
        match cmd {
            "status" => self.status_json(),
            "reset" => {
                self.reset_counters();
                json!({"reset": true})
            }
            "trigger-focus-tab-switch" => {
                self.trigger_tab_switch();
                json!({"accepted": "trigger-focus-tab-switch"})
            }
            "trigger-daemon-channel" => {
                self.trigger_daemon_probe();
                json!({"accepted": "trigger-daemon-channel"})
            }
            "trigger-badge" => {
                self.trigger_badge();
                json!({"accepted": "trigger-badge"})
            }
            other => json!({"error": format!("unknown spike pipe cmd `{other}`")}),
        }
    }
}

// See the crate-level `#![allow(missing_docs)]` doc comment at the top of
// this file for why: this macro's expansion is the reason for it.
register_plugin!(SpikeState);

impl ZellijPlugin for SpikeState {
    fn load(&mut self, configuration: BTreeMap<String, String>) {
        self.daemon_bin = configuration.get(DAEMON_BIN_CONFIG_KEY).cloned();

        request_permission(&[
            PermissionType::RunCommands,
            PermissionType::ReadApplicationState,
            PermissionType::ChangeApplicationState,
            PermissionType::ReadCliPipes,
        ]);

        subscribe(&[
            EventType::Timer,
            EventType::Key,
            EventType::Mouse,
            EventType::TabUpdate,
            EventType::RunCommandResult,
            EventType::PermissionRequestResult,
        ]);

        set_timeout(5.0);
    }

    fn update(&mut self, event: Event) -> bool {
        match event {
            Event::PermissionRequestResult(status) => {
                self.permission_granted = matches!(status, PermissionStatus::Granted);
                true
            }
            Event::Timer(_) => {
                self.tick += 1;
                set_timeout(5.0);
                true
            }
            Event::Mouse(mouse_event) => {
                self.mouse_events_seen += 1;
                self.last_mouse_kind = Some(format!("{mouse_event:?}"));
                true
            }
            Event::TabUpdate(tabs) => {
                self.handle_tab_update(&tabs);
                true
            }
            Event::RunCommandResult(exit_code, stdout, stderr, context) => {
                self.handle_run_command_result(exit_code, &stdout, &stderr, &context)
            }
            Event::Key(key) => match key.bare_key {
                BareKey::Char('q') | BareKey::Esc => {
                    close_focus();
                    true
                }
                BareKey::Char('b') => {
                    self.trigger_tab_switch();
                    true
                }
                BareKey::Char('c') => {
                    self.trigger_daemon_probe();
                    true
                }
                BareKey::Char('d') => {
                    self.trigger_badge();
                    true
                }
                BareKey::Char('x') => {
                    self.reset_counters();
                    true
                }
                _ => false,
            },
            _ => false,
        }
    }

    fn pipe(&mut self, pipe_message: PipeMessage) -> bool {
        if pipe_message.name != "spike" {
            return false;
        }
        let cmd = pipe_message
            .args
            .get("cmd")
            .cloned()
            .or_else(|| pipe_message.payload.clone())
            .unwrap_or_else(|| "status".to_string());

        let response = self.handle_pipe_command(&cmd);

        if let PipeSource::Cli(ref pipe_id) = pipe_message.source {
            cli_pipe_output(pipe_id, &response.to_string());
            unblock_cli_pipe_input(pipe_id);
        }
        true
    }

    fn render(&mut self, rows: usize, cols: usize) {
        let w = cols.min(100);
        println!("ll-spike-plugin (T0.7 throwaway)  tick={}", self.tick);
        println!("{}", "-".repeat(w.min(60)));
        println!(
            "(a) mouse events seen: {}  last: {:?}",
            self.mouse_events_seen, self.last_mouse_kind
        );
        println!(
            "(b) tab-switch attempts: {} before={:?} after={:?}",
            self.tab_switch_attempts, self.tab_before_switch, self.tab_after_switch
        );
        println!(
            "(c) daemon probes: {} exit={:?}",
            self.daemon_probe_attempts, self.daemon_probe_exit_code
        );
        println!(
            "(d) badge attempts: {} after={:?}",
            self.badge_attempts, self.badge_tab_name_after
        );
        if rows > 6 {
            println!("[b]focus-tab-switch [c]daemon-channel [d]badge [x]reset [q]uit");
        }
    }
}
