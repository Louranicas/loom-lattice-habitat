//! T6.2 coverage-extension fixture — the daemon nav action-grammar module
//! shape (`ll-daemon/src/nav.rs`: a `CommandRunner`-driven `zellij action
//! <verb> [arg]` argv builder) is exactly the shape a *naive*,
//! caller-string-driven implementation would be dangerous in: a builder
//! that accepts a free-form verb string rather than a typed, closed
//! `NavAction` allowlist. This fixture pins that the scanner still catches
//! the banned action even inside a `zellij action`-argv-building function
//! shaped like `nav.rs`'s own — proving A1 ("focus-next-pane never emitted,
//! any spelling") holds structurally at the text-scan layer too, not only
//! via `NavAction`'s closed enum (belt and braces, `SPEC_p6-nav-and-
//! profiles_LL20260708.md` §1.2).

/// A hypothetical, INSECURE daemon action builder (never the real
/// `ll-daemon::nav::zellij_action_argv`, which never accepts a free-form
/// verb string at all) — seeded here purely so the scanner proves it would
/// catch this shape if it ever appeared for real.
pub fn insecure_action_argv(session: &str, verb: &str) -> Vec<String> {
    vec!["action".to_string(), verb.to_string(), session.to_string()]
}

/// A caller path that would reach the banned verb through the insecure
/// builder above.
pub fn run_banned_verb(session: &str) -> Vec<String> {
    insecure_action_argv(session, "focus-next-pane")
}
