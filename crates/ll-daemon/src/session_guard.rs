//! The forbidden-session guard (SHO P2 carry-over): the daemon's live
//! [`crate::publisher::ZellijPipeSubstrate`] never shells a `zellij`
//! invocation against an ambient/human session it merely happens to share a
//! host with. Every invocation pins an explicit `--session <name>` argument
//! (`crate::publisher::zellij_pipe_argv`), and this module is the gate that
//! argument passes through first: it refuses the well-known human session
//! `"stellar-bee"` outright, and refuses any name that does not carry one of
//! the caller-supplied lattice-owned prefixes (e.g. `"ll-"`/`"lattice-"`).
//!
//! This is deliberately a pure, allocation-free (beyond the error's own
//! owned `String`) classification: no IO, no process listing, no `zellij`
//! invocation of its own. It cannot *prove* a session was created by the
//! lattice (that would require querying `zellij list-sessions`, a live
//! action this crate's build-time law forbids); it enforces the cheaper,
//! load-bearing half of that property instead — the name itself must look
//! lattice-owned, and must never be the one name known to be a human's
//! live working session.

use std::fmt;

/// The well-known human/ambient session names this daemon must never target
/// (`CLAUDE.local.md` §10: "first light = live Spine+Sidebar in parallel
/// burn-in session (`stellar-bee` untouched)"). Checked case-insensitively
/// and independent of any lattice-prefix allowlist — even a caller who
/// (mis)configures a lattice prefix matching one of these names is still
/// refused.
const FORBIDDEN_SESSION_NAMES: &[&str] = &["stellar-bee"];

/// Returns the daemon's forbidden-session-name list.
///
/// Currently a single entry (`"stellar-bee"`, the human's live burn-in
/// session), returned as a slice so future entries are additive and every
/// caller iterating this list keeps working unchanged.
#[must_use]
pub fn forbidden_session_names() -> &'static [&'static str] {
    FORBIDDEN_SESSION_NAMES
}

/// A session name failed the lattice-ownership guard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionGuardError {
    /// The name exactly matches (case-insensitively) an entry in
    /// [`forbidden_session_names`] — refused unconditionally, regardless of
    /// any lattice-prefix allowlist.
    Forbidden(String),
    /// The name does not start with any of the caller-supplied
    /// lattice-owned prefixes, so it cannot be confirmed lattice-owned.
    NotLatticeOwned(String),
    /// The name was empty (or contained only whitespace) after trimming.
    Empty,
}

impl fmt::Display for SessionGuardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SessionGuardError::Forbidden(name) => {
                write!(f, "session '{name}' is on the forbidden-session list; refusing to target it")
            }
            SessionGuardError::NotLatticeOwned(name) => {
                write!(f, "session '{name}' does not carry a lattice-owned prefix; refusing to target it")
            }
            SessionGuardError::Empty => write!(f, "session name is empty; refusing to target it"),
        }
    }
}

impl std::error::Error for SessionGuardError {}

/// Validates that `name` is safe for the daemon to target with a `zellij`
/// invocation: non-empty, not on the [`forbidden_session_names`] list, and
/// prefixed with one of `lattice_prefixes` (case-insensitive prefix match).
///
/// An empty `lattice_prefixes` slice means no prefix can ever match, so
/// every non-empty, non-forbidden name is refused as
/// [`SessionGuardError::NotLatticeOwned`] — the fail-closed default when a
/// caller has not configured any lattice-owned prefixes at all.
///
/// Check order (each is independently load-bearing, and the order matters
/// for which error a caller sees first): empty check, then the forbidden
/// list, then the prefix allowlist.
///
/// # Errors
///
/// Returns [`SessionGuardError::Empty`] if `name` trims to nothing,
/// [`SessionGuardError::Forbidden`] if `name` matches (case-insensitively) a
/// [`forbidden_session_names`] entry, or
/// [`SessionGuardError::NotLatticeOwned`] if `name` does not start with any
/// of `lattice_prefixes` (case-insensitive).
pub fn validate_session_name(name: &str, lattice_prefixes: &[&str]) -> Result<(), SessionGuardError> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(SessionGuardError::Empty);
    }
    if forbidden_session_names()
        .iter()
        .any(|forbidden| forbidden.eq_ignore_ascii_case(trimmed))
    {
        return Err(SessionGuardError::Forbidden(trimmed.to_owned()));
    }
    let normalized = trimmed.to_ascii_lowercase();
    let is_lattice_owned = lattice_prefixes
        .iter()
        .any(|prefix| normalized.starts_with(prefix.to_ascii_lowercase().as_str()));
    if !is_lattice_owned {
        return Err(SessionGuardError::NotLatticeOwned(trimmed.to_owned()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{forbidden_session_names, validate_session_name, SessionGuardError};

    const LL_PREFIXES: &[&str] = &["ll-", "lattice-"];

    // ── forbidden_session_names ─────────────────────────────────────────

    #[test]
    fn forbidden_session_names_includes_stellar_bee() {
        assert!(forbidden_session_names().contains(&"stellar-bee"));
    }

    #[test]
    fn forbidden_session_names_is_non_empty() {
        assert!(!forbidden_session_names().is_empty());
    }

    #[test]
    fn forbidden_session_names_has_no_duplicate_entries() {
        let names = forbidden_session_names();
        let mut seen = std::collections::HashSet::new();
        for name in names {
            assert!(seen.insert(*name), "duplicate forbidden name: {name}");
        }
    }

    #[test]
    fn forbidden_session_names_entries_are_lowercase() {
        for name in forbidden_session_names() {
            assert_eq!(*name, name.to_ascii_lowercase());
        }
    }

    #[test]
    fn forbidden_session_names_returns_the_same_slice_on_repeat_calls() {
        assert_eq!(forbidden_session_names(), forbidden_session_names());
    }

    // ── empty / whitespace-only names ───────────────────────────────────

    #[test]
    fn empty_string_is_refused_as_empty() {
        let err = validate_session_name("", LL_PREFIXES).expect_err("must refuse");
        assert_eq!(err, SessionGuardError::Empty);
    }

    #[test]
    fn whitespace_only_name_is_refused_as_empty() {
        let err = validate_session_name("   ", LL_PREFIXES).expect_err("must refuse");
        assert_eq!(err, SessionGuardError::Empty);
    }

    #[test]
    fn tab_and_newline_only_name_is_refused_as_empty() {
        let err = validate_session_name("\t\n", LL_PREFIXES).expect_err("must refuse");
        assert_eq!(err, SessionGuardError::Empty);
    }

    #[test]
    fn empty_check_wins_over_forbidden_check() {
        // An empty name can never simultaneously be checked against the
        // forbidden list first; this pins the actual precedence.
        let err = validate_session_name("", LL_PREFIXES).expect_err("must refuse");
        assert!(matches!(err, SessionGuardError::Empty));
    }

    // ── forbidden list: stellar-bee and case variants ───────────────────

    #[test]
    fn stellar_bee_exact_match_is_forbidden() {
        let err = validate_session_name("stellar-bee", LL_PREFIXES).expect_err("must refuse");
        assert_eq!(err, SessionGuardError::Forbidden("stellar-bee".to_owned()));
    }

    #[test]
    fn stellar_bee_uppercase_is_forbidden() {
        let err = validate_session_name("STELLAR-BEE", LL_PREFIXES).expect_err("must refuse");
        assert!(matches!(err, SessionGuardError::Forbidden(_)));
    }

    #[test]
    fn stellar_bee_mixed_case_is_forbidden() {
        let err = validate_session_name("Stellar-Bee", LL_PREFIXES).expect_err("must refuse");
        assert!(matches!(err, SessionGuardError::Forbidden(_)));
    }

    #[test]
    fn stellar_bee_with_surrounding_whitespace_is_forbidden() {
        let err = validate_session_name("  stellar-bee  ", LL_PREFIXES).expect_err("must refuse");
        assert_eq!(err, SessionGuardError::Forbidden("stellar-bee".to_owned()));
    }

    #[test]
    fn stellar_bee_is_forbidden_even_with_a_matching_lattice_prefix_configured() {
        // A caller who (mis)configures a lattice prefix that would
        // otherwise match "stellar-bee" still gets refused: the forbidden
        // list is unconditional, not merely a default.
        let err = validate_session_name("stellar-bee", &["stellar-"]).expect_err("must refuse");
        assert!(matches!(err, SessionGuardError::Forbidden(_)));
    }

    #[test]
    fn a_session_name_merely_containing_stellar_bee_as_a_substring_is_not_forbidden_by_that_alone() {
        // The forbidden check is an exact-name match, not a substring
        // search — "ll-stellar-bee-mirror" is a distinct, lattice-prefixed
        // name and must be judged on the prefix rule instead.
        let result = validate_session_name("ll-stellar-bee-mirror", LL_PREFIXES);
        assert!(result.is_ok(), "distinct lattice-prefixed name must not be blanket-refused");
    }

    #[test]
    fn stellar_bee_prefix_without_the_full_name_is_not_forbidden_by_that_check() {
        // "stellar-bee-two" is not an exact match against "stellar-bee";
        // whether it passes depends only on the prefix allowlist.
        let result = validate_session_name("stellar-bee-two", LL_PREFIXES);
        assert!(matches!(result, Err(SessionGuardError::NotLatticeOwned(_))));
    }

    // ── lattice-owned prefix allowlist ───────────────────────────────────

    #[test]
    fn ll_prefixed_name_is_accepted() {
        assert!(validate_session_name("ll-main", LL_PREFIXES).is_ok());
    }

    #[test]
    fn lattice_prefixed_name_is_accepted() {
        assert!(validate_session_name("lattice-p2", LL_PREFIXES).is_ok());
    }

    #[test]
    fn unprefixed_name_is_refused_as_not_lattice_owned() {
        let err = validate_session_name("random-session", LL_PREFIXES).expect_err("must refuse");
        assert_eq!(err, SessionGuardError::NotLatticeOwned("random-session".to_owned()));
    }

    #[test]
    fn human_looking_session_name_is_refused() {
        let err = validate_session_name("luke-main", LL_PREFIXES).expect_err("must refuse");
        assert!(matches!(err, SessionGuardError::NotLatticeOwned(_)));
    }

    #[test]
    fn prefix_match_is_case_insensitive() {
        assert!(validate_session_name("LL-Main", LL_PREFIXES).is_ok());
        assert!(validate_session_name("Lattice-P2", LL_PREFIXES).is_ok());
    }

    #[test]
    fn mixed_case_prefix_configuration_still_matches() {
        assert!(validate_session_name("ll-main", &["LL-"]).is_ok());
    }

    #[test]
    fn empty_prefix_list_refuses_every_nonempty_non_forbidden_name() {
        let err = validate_session_name("ll-main", &[]).expect_err("must refuse: no prefixes configured");
        assert_eq!(err, SessionGuardError::NotLatticeOwned("ll-main".to_owned()));
    }

    #[test]
    fn empty_prefix_list_still_refuses_stellar_bee_as_forbidden_not_not_lattice_owned() {
        // The forbidden check runs before the prefix check, so an empty
        // prefix list does not change *which* error stellar-bee gets.
        let err = validate_session_name("stellar-bee", &[]).expect_err("must refuse");
        assert_eq!(err, SessionGuardError::Forbidden("stellar-bee".to_owned()));
    }

    #[test]
    fn a_prefix_that_is_the_empty_string_matches_everything() {
        // starts_with("") is always true; this documents that a caller who
        // supplies an empty-string prefix has effectively disabled the
        // allowlist (a caller misconfiguration, not this function's bug).
        assert!(validate_session_name("anything", &[""]).is_ok());
    }

    #[test]
    fn multiple_prefixes_accept_a_match_on_any_one_of_them() {
        let prefixes = &["ll-", "lattice-", "loom-"];
        assert!(validate_session_name("loom-engine", prefixes).is_ok());
    }

    #[test]
    fn name_matching_none_of_several_prefixes_is_refused() {
        let prefixes = &["ll-", "lattice-", "loom-"];
        let err = validate_session_name("gate-runner", prefixes).expect_err("must refuse");
        assert!(matches!(err, SessionGuardError::NotLatticeOwned(_)));
    }

    #[test]
    fn prefix_match_requires_the_prefix_at_the_start_not_anywhere_in_the_name() {
        // "main-ll-mirror" contains "ll-" but does not *start* with it.
        let err = validate_session_name("main-ll-mirror", LL_PREFIXES).expect_err("must refuse");
        assert!(matches!(err, SessionGuardError::NotLatticeOwned(_)));
    }

    #[test]
    fn exact_prefix_with_nothing_after_it_is_accepted() {
        // "ll-" itself starts with "ll-" (the empty suffix case).
        assert!(validate_session_name("ll-", LL_PREFIXES).is_ok());
    }

    #[test]
    fn name_shorter_than_the_prefix_is_refused() {
        let err = validate_session_name("ll", LL_PREFIXES).expect_err("must refuse");
        assert!(matches!(err, SessionGuardError::NotLatticeOwned(_)));
    }

    #[test]
    fn name_with_leading_whitespace_and_a_valid_prefix_is_accepted_after_trim() {
        assert!(validate_session_name("  ll-main  ", LL_PREFIXES).is_ok());
    }

    #[test]
    fn unicode_session_name_without_a_matching_prefix_is_refused_not_panicking() {
        let err = validate_session_name("łł-main", LL_PREFIXES).expect_err("must refuse");
        assert!(matches!(err, SessionGuardError::NotLatticeOwned(_)));
    }

    #[test]
    fn digits_only_session_name_is_refused() {
        let err = validate_session_name("12345", LL_PREFIXES).expect_err("must refuse");
        assert!(matches!(err, SessionGuardError::NotLatticeOwned(_)));
    }

    #[test]
    fn a_single_dash_is_refused_as_not_lattice_owned() {
        let err = validate_session_name("-", LL_PREFIXES).expect_err("must refuse");
        assert!(matches!(err, SessionGuardError::NotLatticeOwned(_)));
    }

    #[test]
    fn very_long_lattice_prefixed_name_is_accepted() {
        let long_name = format!("ll-{}", "x".repeat(500));
        assert!(validate_session_name(&long_name, LL_PREFIXES).is_ok());
    }

    #[test]
    fn very_long_non_prefixed_name_is_refused() {
        let long_name = "x".repeat(500);
        let err = validate_session_name(&long_name, LL_PREFIXES).expect_err("must refuse");
        assert!(matches!(err, SessionGuardError::NotLatticeOwned(_)));
    }

    // ── Display ───────────────────────────────────────────────────────

    #[test]
    fn forbidden_display_names_the_offending_session() {
        let err = SessionGuardError::Forbidden("stellar-bee".to_owned());
        let text = err.to_string();
        assert!(text.contains("stellar-bee"));
        assert!(text.contains("forbidden") || text.contains("refusing"));
    }

    #[test]
    fn not_lattice_owned_display_names_the_offending_session() {
        let err = SessionGuardError::NotLatticeOwned("random".to_owned());
        assert!(err.to_string().contains("random"));
    }

    #[test]
    fn empty_display_does_not_panic_and_is_non_empty_text() {
        let err = SessionGuardError::Empty;
        assert!(!err.to_string().is_empty());
    }

    #[test]
    fn display_messages_are_distinguishable_across_variants() {
        let forbidden = SessionGuardError::Forbidden("x".to_owned()).to_string();
        let not_owned = SessionGuardError::NotLatticeOwned("x".to_owned()).to_string();
        let empty = SessionGuardError::Empty.to_string();
        assert_ne!(forbidden, not_owned);
        assert_ne!(forbidden, empty);
        assert_ne!(not_owned, empty);
    }

    // ── equality / clone ─────────────────────────────────────────────────

    #[test]
    fn session_guard_error_equality_compares_variant_and_payload() {
        let a = SessionGuardError::Forbidden("x".to_owned());
        let b = SessionGuardError::Forbidden("x".to_owned());
        let c = SessionGuardError::Forbidden("y".to_owned());
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn session_guard_error_distinguishes_forbidden_from_not_lattice_owned_with_same_payload() {
        let forbidden = SessionGuardError::Forbidden("x".to_owned());
        let not_owned = SessionGuardError::NotLatticeOwned("x".to_owned());
        assert_ne!(forbidden, not_owned);
    }

    #[test]
    fn session_guard_error_is_cloneable() {
        let original = SessionGuardError::NotLatticeOwned("y".to_owned());
        let cloned = original.clone();
        assert_eq!(original, cloned);
    }

    #[test]
    fn session_guard_error_implements_std_error() {
        fn assert_error<E: std::error::Error>(_err: &E) {}
        assert_error(&SessionGuardError::Empty);
    }

    // ── real-world-shaped names (regression pins) ───────────────────────

    #[test]
    fn a_realistic_lattice_daemon_session_name_is_accepted() {
        assert!(validate_session_name("ll-daemon-primary", LL_PREFIXES).is_ok());
    }

    #[test]
    fn a_realistic_ambient_dev_session_name_is_refused() {
        let err = validate_session_name("dev-workspace", LL_PREFIXES).expect_err("must refuse");
        assert!(matches!(err, SessionGuardError::NotLatticeOwned(_)));
    }

    #[test]
    fn session_name_equal_to_stellar_bee_with_trailing_dash_is_not_the_forbidden_name() {
        // "stellar-bee-" is a distinct string from "stellar-bee"; it must
        // be judged solely on the prefix rule.
        let err = validate_session_name("stellar-bee-", LL_PREFIXES).expect_err("must refuse");
        assert!(matches!(err, SessionGuardError::NotLatticeOwned(_)));
    }

    #[test]
    fn hyphen_only_prefix_matching_is_exact_not_fuzzy() {
        // "ll" (no trailing dash) must not match the "ll-" prefix.
        let err = validate_session_name("llmain", LL_PREFIXES).expect_err("must refuse");
        assert!(matches!(err, SessionGuardError::NotLatticeOwned(_)));
    }

    #[test]
    fn validate_session_name_never_panics_across_a_battery_of_odd_inputs() {
        let odd_inputs = [
            "", " ", "\0", "ll-\0", "🦀", "ll-🦀", "-", "--", "ll--", "LATTICE-", "lattice",
            "STELLAR-BEE", "Stellar-Bee ", " stellar-bee",
        ];
        for input in odd_inputs {
            let _ = validate_session_name(input, LL_PREFIXES);
        }
    }

    #[test]
    fn trailing_null_byte_name_with_valid_prefix_is_still_judged_by_prefix_rule() {
        let result = validate_session_name("ll-main\0", LL_PREFIXES);
        assert!(result.is_ok());
    }

    #[test]
    fn ok_result_carries_no_payload() {
        let result = validate_session_name("ll-main", LL_PREFIXES);
        assert_eq!(result, Ok(()));
    }

    #[test]
    fn lattice_dash_prefix_alone_does_not_accidentally_match_loom_names() {
        let err = validate_session_name("loom-orchestrator", LL_PREFIXES).expect_err("must refuse");
        assert!(matches!(err, SessionGuardError::NotLatticeOwned(_)));
    }

    #[test]
    fn two_calls_with_identical_inputs_return_identical_results() {
        let first = validate_session_name("ll-main", LL_PREFIXES);
        let second = validate_session_name("ll-main", LL_PREFIXES);
        assert_eq!(first, second);
    }

    #[test]
    fn two_calls_with_identical_forbidden_inputs_return_identical_errors() {
        let first = validate_session_name("stellar-bee", LL_PREFIXES);
        let second = validate_session_name("stellar-bee", LL_PREFIXES);
        assert_eq!(first, second);
    }

    #[test]
    fn name_with_only_the_lattice_dash_prefix_repeated_is_accepted() {
        assert!(validate_session_name("lattice-lattice-lattice", LL_PREFIXES).is_ok());
    }
}
