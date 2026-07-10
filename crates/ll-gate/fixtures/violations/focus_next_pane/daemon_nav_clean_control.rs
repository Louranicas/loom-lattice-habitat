//! T6.2 coverage-extension negative control — mirrors the REAL shape
//! `ll-daemon::nav::zellij_action_argv` uses: only the two allowlisted
//! verbs (`go-to-tab`/`move-focus`) are ever built, always from typed data
//! (never a caller-supplied string), so this file must produce **zero**
//! `focus-next-pane` violations — proving the scanner's precision matches
//! the real daemon module (`crates/ll-gate/tests/fixtures.rs`'s
//! `daemon_nav_shipped_module_scan_is_clean` test scans the actual shipped
//! `nav.rs` directly for the live regression pin; this fixture is the
//! hand-authored control demonstrating the *shape* is clean).

/// The closed verb vocabulary this module ever builds — matches
/// `ll_daemon::nav::EmittableNavAction`'s two variants exactly.
enum Verb {
    GoToTab(u8),
    MoveFocusLeft,
    MoveFocusRight,
    MoveFocusUp,
    MoveFocusDown,
}

/// Builds a `zellij action <verb> [arg]` argv from the closed [`Verb`]
/// vocabulary only — directional `move-focus`, never `focus-next-pane`
/// (`CLAUDE.md`).
pub fn action_argv(verb: Verb) -> Vec<String> {
    match verb {
        Verb::GoToTab(n) => vec!["action".to_string(), "go-to-tab".to_string(), n.to_string()],
        Verb::MoveFocusLeft => vec!["action".to_string(), "move-focus".to_string(), "left".to_string()],
        Verb::MoveFocusRight => vec!["action".to_string(), "move-focus".to_string(), "right".to_string()],
        Verb::MoveFocusUp => vec!["action".to_string(), "move-focus".to_string(), "up".to_string()],
        Verb::MoveFocusDown => vec!["action".to_string(), "move-focus".to_string(), "down".to_string()],
    }
}
