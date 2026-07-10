//! Autolock manifest — the DATA describing which foreground applications
//! must own a pane's keymap (chords pass through to the app instead of the
//! lattice) while they hold focus.
//!
//! `SPEC_p6-nav-and-profiles_LL20260708.md` §3 (P6-N5, T6.3): "fg-process
//! patterns that must lock the pane's keymap passthrough so the app owns
//! the keys -- `nvim`, `lazygit`, agent TUIs, `less`/`fzf`. A `LockManifest`
//! = list of match rules (exact/prefix/regex over the fg command)." This
//! module implements the exact/prefix/substring family with plain [`str`]
//! operations only (no `regex` dependency in the workspace tree — the same
//! regex-free house law [`crate::manifests::rules`] follows for detection
//! manifests).

use std::fmt;

/// How a [`LockRule`]'s `pattern` is compared against a foreground command
/// string. Every variant is a plain, regex-free [`str`] operation (house
/// law: no `regex` crate in the dependency tree).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MatchKind {
    /// The foreground command must equal `pattern` exactly, byte for byte.
    Exact,
    /// The foreground command must start with `pattern`.
    Prefix,
    /// The foreground command must contain `pattern` anywhere within it.
    Substring,
}

impl MatchKind {
    /// Returns `true` if `command` satisfies this match kind against
    /// `pattern`.
    #[must_use]
    pub fn matches(self, pattern: &str, command: &str) -> bool {
        match self {
            Self::Exact => command == pattern,
            Self::Prefix => command.starts_with(pattern),
            Self::Substring => command.contains(pattern),
        }
    }

    /// Returns the canonical `snake_case` label for this match kind (the
    /// same token style [`crate::manifests::rules::Region::as_str`] uses).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::Prefix => "prefix",
            Self::Substring => "substring",
        }
    }
}

impl fmt::Display for MatchKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Which slice of the foreground command a [`LockRule`] is compared
/// against.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MatchScope {
    /// Compare `pattern` against the full, trimmed command line. Safe for
    /// [`MatchKind::Exact`]/[`MatchKind::Prefix`] (both anchor at the start
    /// of the string, so an unrelated LATER token can never falsely satisfy
    /// them -- e.g. `"run nvim file.rs"` never satisfies
    /// `Prefix("nvim ")`), but is the WRONG scope for
    /// [`MatchKind::Substring`] (unanchored -- see [`MatchScope::Argv0`]'s
    /// doc for the concrete lock-DoS an unanchored, `FullCommand`-scoped
    /// substring rule caused).
    FullCommand,
    /// Compare `pattern` against ONLY the command's argv0 basename (see
    /// [`argv0_basename`]) -- the program actually executing, never an
    /// argument elsewhere on the line.
    ///
    /// Closes a real P6 finding: the built-in `claude-code` rule used to be
    /// [`MatchKind::Substring`] scoped to [`MatchScope::FullCommand`],
    /// i.e. `command.contains("claude-code")` over the WHOLE line -- so
    /// `"git log claude-code"` (a `git` search argument named
    /// `claude-code`, not the running program) satisfied it and locked the
    /// pane to `claude` when nothing claude-related was ever in the
    /// foreground (a lock-DoS / overmatch). [`LockRule::substring`] now
    /// defaults to this scope; it is the only safe scope for
    /// [`MatchKind::Substring`] in this manifest.
    Argv0,
}

/// Extracts the ARGV0 basename [`MatchScope::Argv0`] compares against:
/// `command`'s first whitespace-separated token, with any path prefix
/// stripped (the text after the last `/`). This is the program actually
/// executing, NOT an interpreter's script argument:
/// `"node /usr/local/bin/claude-code"` -> `"node"` (`node` is what is
/// running; the wrapped script is deliberately not treated as though it
/// owned the foreground -- collapsing that distinction is exactly the
/// overmatch [`MatchScope::Argv0`] closes).
/// `"/usr/local/bin/claude-code"` -> `"claude-code"` (a bare absolute-path
/// invocation's basename IS the executing program). An empty or
/// whitespace-only `command` yields `""`, which no non-empty pattern can
/// match.
#[must_use]
pub fn argv0_basename(command: &str) -> &str {
    let first_token = command.split_whitespace().next().unwrap_or("");
    first_token.rsplit('/').next().unwrap_or(first_token)
}

/// One autolock rule: if a foreground command satisfies `kind` against
/// `pattern` (compared against the slice `scope` selects), the pane's
/// keymap locks (passthrough) to `app_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockRule {
    /// The application identity this rule locks to when it fires (e.g.
    /// `"nvim"`, `"claude"`). Multiple rules may share an `app_id` (an app
    /// commonly needs both an exact-invocation rule and a
    /// prefix-with-arguments rule).
    pub app_id: String,
    /// How `pattern` is compared against the selected command slice.
    pub kind: MatchKind,
    /// The comparison value [`MatchKind::matches`] tests the selected
    /// command slice against.
    pub pattern: String,
    /// Which slice of the foreground command `pattern` is compared
    /// against.
    pub scope: MatchScope,
}

impl LockRule {
    /// Builds a rule from its three historical parts, scoped to
    /// [`MatchScope::FullCommand`] (the historical default, safe for
    /// [`MatchKind::Exact`]/[`MatchKind::Prefix`]; use [`LockRule::scoped`]
    /// directly for [`MatchScope::Argv0`]).
    pub fn new(app_id: impl Into<String>, kind: MatchKind, pattern: impl Into<String>) -> Self {
        Self::scoped(app_id, kind, pattern, MatchScope::FullCommand)
    }

    /// Builds a rule from all four parts directly, with an explicit
    /// [`MatchScope`] -- the general form the by-kind convenience
    /// constructors build on.
    pub fn scoped(app_id: impl Into<String>, kind: MatchKind, pattern: impl Into<String>, scope: MatchScope) -> Self {
        Self {
            app_id: app_id.into(),
            kind,
            pattern: pattern.into(),
            scope,
        }
    }

    /// Builds an [`MatchKind::Exact`] rule, scoped to
    /// [`MatchScope::FullCommand`].
    pub fn exact(app_id: impl Into<String>, pattern: impl Into<String>) -> Self {
        Self::new(app_id, MatchKind::Exact, pattern)
    }

    /// Builds an [`MatchKind::Prefix`] rule, scoped to
    /// [`MatchScope::FullCommand`].
    pub fn prefix(app_id: impl Into<String>, pattern: impl Into<String>) -> Self {
        Self::new(app_id, MatchKind::Prefix, pattern)
    }

    /// Builds an [`MatchKind::Substring`] rule scoped to
    /// [`MatchScope::Argv0`] -- the only safe scope for an unanchored
    /// substring match (see [`MatchScope::Argv0`]'s doc for the lock-DoS
    /// this default closes). Use [`LockRule::scoped`] directly with
    /// [`MatchScope::FullCommand`] if a whole-line substring rule is
    /// genuinely required (no built-in rule uses one).
    pub fn substring(app_id: impl Into<String>, pattern: impl Into<String>) -> Self {
        Self::scoped(app_id, MatchKind::Substring, pattern, MatchScope::Argv0)
    }

    /// Returns `true` if `command` fires this rule: `self.kind` compared
    /// against whichever slice of `command` `self.scope` selects.
    #[must_use]
    pub fn matches(&self, command: &str) -> bool {
        let candidate = match self.scope {
            MatchScope::FullCommand => command,
            MatchScope::Argv0 => argv0_basename(command),
        };
        self.kind.matches(&self.pattern, candidate)
    }
}

/// The current schema version of [`LockManifest`] — bump whenever the rule
/// shape changes (SPEC §3: "Versioned, extensible").
pub const LOCK_MANIFEST_VERSION: u32 = 1;

/// A versioned, ordered set of [`LockRule`]s. Rules are evaluated in
/// declaration order by [`LockManifest::match_command`]; the FIRST rule
/// that fires wins (a manifest author who wants app A to take priority
/// over app B when both could plausibly match simply lists A's rule
/// first).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockManifest {
    version: u32,
    rules: Vec<LockRule>,
}

impl LockManifest {
    /// Builds an empty manifest at [`LOCK_MANIFEST_VERSION`] that matches
    /// no command.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            version: LOCK_MANIFEST_VERSION,
            rules: Vec::new(),
        }
    }

    /// Builds a manifest from an explicit version and rule set.
    #[must_use]
    pub fn new(version: u32, rules: Vec<LockRule>) -> Self {
        Self { version, rules }
    }

    /// This manifest's schema version.
    #[must_use]
    pub fn version(&self) -> u32 {
        self.version
    }

    /// This manifest's rules, in evaluation order.
    #[must_use]
    pub fn rules(&self) -> &[LockRule] {
        &self.rules
    }

    /// Returns a copy of `self` with `rule` appended (builder style).
    #[must_use]
    pub fn with_rule(mut self, rule: LockRule) -> Self {
        self.rules.push(rule);
        self
    }

    /// Appends `rule` to this manifest in place.
    pub fn push_rule(&mut self, rule: LockRule) {
        self.rules.push(rule);
    }

    /// Returns the first rule (in declaration order) that fires against
    /// `command`, or `None` if no rule matches. `command` is trimmed of
    /// leading/trailing whitespace before evaluation; an empty (or
    /// whitespace-only) command never matches anything, by construction.
    #[must_use]
    pub fn match_command(&self, command: &str) -> Option<&LockRule> {
        let trimmed = command.trim();
        if trimmed.is_empty() {
            return None;
        }
        self.rules.iter().find(|rule| rule.matches(trimmed))
    }

    /// The curated default manifest (SPEC §3): `nvim`, `lazygit`, the agent
    /// TUIs (`claude`, `pi`, `codex`), `less`, and `fzf` each own the pane's
    /// keys while they hold the foreground. Every app gets an
    /// [`MatchKind::Exact`] rule (bare invocation) plus an
    /// [`MatchKind::Prefix`] rule with a trailing space (invocation with
    /// arguments, e.g. `"nvim file.rs"`) so a same-prefixed but unrelated
    /// binary (e.g. `"nvim-tree-explorer"`) does not falsely lock. `claude`
    /// additionally gets an [`MatchKind::Substring`] rule for
    /// `"claude-code"` wrapper invocations (e.g. `"node
    /// /usr/local/bin/claude-code"`).
    #[must_use]
    pub fn default_manifest() -> Self {
        Self::empty()
            .with_rule(LockRule::exact("nvim", "nvim"))
            .with_rule(LockRule::prefix("nvim", "nvim "))
            .with_rule(LockRule::exact("lazygit", "lazygit"))
            .with_rule(LockRule::prefix("lazygit", "lazygit "))
            .with_rule(LockRule::exact("claude", "claude"))
            .with_rule(LockRule::prefix("claude", "claude "))
            .with_rule(LockRule::substring("claude", "claude-code"))
            .with_rule(LockRule::exact("pi", "pi"))
            .with_rule(LockRule::prefix("pi", "pi "))
            .with_rule(LockRule::exact("codex", "codex"))
            .with_rule(LockRule::prefix("codex", "codex "))
            .with_rule(LockRule::exact("less", "less"))
            .with_rule(LockRule::prefix("less", "less "))
            .with_rule(LockRule::exact("fzf", "fzf"))
            .with_rule(LockRule::prefix("fzf", "fzf "))
    }
}

impl Default for LockManifest {
    /// The default manifest is the curated [`LockManifest::default_manifest`]
    /// set, not an empty one — an autolock engine constructed via
    /// `LockManifest::default()` locks on the well-known app set out of the
    /// box.
    fn default() -> Self {
        Self::default_manifest()
    }
}

#[cfg(test)]
mod tests {
    use super::{argv0_basename, LockManifest, LockRule, MatchKind, MatchScope, LOCK_MANIFEST_VERSION};

    // ---- MatchKind ----------------------------------------------------

    #[test]
    fn match_kind_exact_matches_identical_strings() {
        assert!(MatchKind::Exact.matches("nvim", "nvim"));
    }

    #[test]
    fn match_kind_exact_rejects_different_strings() {
        assert!(!MatchKind::Exact.matches("nvim", "vim"));
    }

    #[test]
    fn match_kind_exact_rejects_prefix_only_match() {
        assert!(!MatchKind::Exact.matches("nvim", "nvim file.rs"));
    }

    #[test]
    fn match_kind_prefix_matches_when_command_starts_with_pattern() {
        assert!(MatchKind::Prefix.matches("nvim ", "nvim file.rs"));
    }

    #[test]
    fn match_kind_prefix_rejects_when_pattern_is_not_at_the_start() {
        assert!(!MatchKind::Prefix.matches("nvim ", "run nvim file.rs"));
    }

    #[test]
    fn match_kind_prefix_matches_full_equality_too() {
        assert!(MatchKind::Prefix.matches("nvim", "nvim"));
    }

    #[test]
    fn match_kind_substring_matches_when_pattern_anywhere_in_command() {
        assert!(MatchKind::Substring.matches("claude-code", "node /usr/local/bin/claude-code"));
    }

    #[test]
    fn match_kind_substring_matches_at_start_and_end() {
        assert!(MatchKind::Substring.matches("fzf", "fzf"));
        assert!(MatchKind::Substring.matches("fzf", "wrap-fzf"));
    }

    #[test]
    fn match_kind_substring_rejects_when_absent() {
        assert!(!MatchKind::Substring.matches("fzf", "grep"));
    }

    #[test]
    fn match_kind_display_produces_expected_labels() {
        assert_eq!(MatchKind::Exact.to_string(), "exact");
        assert_eq!(MatchKind::Prefix.to_string(), "prefix");
        assert_eq!(MatchKind::Substring.to_string(), "substring");
    }

    #[test]
    fn match_kind_as_str_round_trips_display() {
        for kind in [MatchKind::Exact, MatchKind::Prefix, MatchKind::Substring] {
            assert_eq!(kind.as_str(), kind.to_string());
        }
    }

    // ---- LockRule -------------------------------------------------------

    #[test]
    fn lock_rule_exact_constructor_sets_kind() {
        let rule = LockRule::exact("nvim", "nvim");
        assert_eq!(rule.kind, MatchKind::Exact);
        assert_eq!(rule.app_id, "nvim");
        assert_eq!(rule.pattern, "nvim");
        assert_eq!(rule.scope, MatchScope::FullCommand);
    }

    #[test]
    fn lock_rule_prefix_constructor_sets_kind() {
        let rule = LockRule::prefix("nvim", "nvim ");
        assert_eq!(rule.kind, MatchKind::Prefix);
        assert_eq!(rule.scope, MatchScope::FullCommand);
    }

    #[test]
    fn lock_rule_substring_constructor_sets_kind() {
        let rule = LockRule::substring("claude", "claude-code");
        assert_eq!(rule.kind, MatchKind::Substring);
    }

    #[test]
    fn lock_rule_substring_constructor_defaults_to_argv0_scope() {
        // The P6 LOW lock-DoS fix: a convenience `substring()` rule must
        // never default to the unanchored, whole-line scope.
        let rule = LockRule::substring("claude", "claude-code");
        assert_eq!(rule.scope, MatchScope::Argv0);
    }

    #[test]
    fn lock_rule_new_constructor_sets_all_three_fields() {
        let rule = LockRule::new("less", MatchKind::Prefix, "less ");
        assert_eq!(rule.app_id, "less");
        assert_eq!(rule.kind, MatchKind::Prefix);
        assert_eq!(rule.pattern, "less ");
        assert_eq!(rule.scope, MatchScope::FullCommand);
    }

    #[test]
    fn lock_rule_scoped_constructor_sets_all_four_fields() {
        let rule = LockRule::scoped("claude", MatchKind::Substring, "claude-code", MatchScope::Argv0);
        assert_eq!(rule.app_id, "claude");
        assert_eq!(rule.kind, MatchKind::Substring);
        assert_eq!(rule.pattern, "claude-code");
        assert_eq!(rule.scope, MatchScope::Argv0);
    }

    #[test]
    fn lock_rule_matches_delegates_to_match_kind() {
        let rule = LockRule::prefix("nvim", "nvim ");
        assert!(rule.matches("nvim README.md"));
        assert!(!rule.matches("vim README.md"));
    }

    #[test]
    fn lock_rule_matches_is_case_sensitive() {
        let rule = LockRule::exact("nvim", "nvim");
        assert!(!rule.matches("NVIM"));
    }

    // ---- MatchScope / argv0_basename (P6 LOW lock-DoS regression) --------

    #[test]
    fn argv0_basename_returns_the_first_token_when_no_path() {
        assert_eq!(argv0_basename("nvim src/main.rs"), "nvim");
    }

    #[test]
    fn argv0_basename_strips_a_path_prefix() {
        assert_eq!(argv0_basename("/usr/local/bin/claude-code --resume"), "claude-code");
    }

    #[test]
    fn argv0_basename_of_an_interpreter_wrapped_invocation_is_the_interpreter() {
        // The program actually executing is `node`; the script it is
        // interpreting is deliberately NOT treated as if it owned the
        // foreground -- collapsing that distinction is exactly the
        // overmatch this type closes.
        assert_eq!(argv0_basename("node /usr/local/bin/claude-code"), "node");
    }

    #[test]
    fn argv0_basename_of_empty_command_is_empty() {
        assert_eq!(argv0_basename(""), "");
        assert_eq!(argv0_basename("   "), "");
    }

    #[test]
    fn a_full_command_scoped_rule_matches_against_the_whole_line() {
        let rule = LockRule::scoped("x", MatchKind::Substring, "log", MatchScope::FullCommand);
        assert!(rule.matches("git log claude-code"));
    }

    #[test]
    fn an_argv0_scoped_substring_rule_does_not_match_an_unrelated_argument() {
        // The concrete P6 LOW finding: `claude-code` appearing as a `git
        // log` search argument must never lock the pane to `claude`.
        let rule = LockRule::substring("claude", "claude-code");
        assert!(!rule.matches("git log claude-code"));
    }

    #[test]
    fn an_argv0_scoped_substring_rule_matches_a_bare_absolute_path_invocation() {
        let rule = LockRule::substring("claude", "claude-code");
        assert!(rule.matches("/usr/local/bin/claude-code --resume"));
    }

    #[test]
    fn an_argv0_scoped_substring_rule_does_not_match_an_interpreter_wrapped_invocation() {
        // `node` is the executing program, not `claude-code` -- see
        // `argv0_basename_of_an_interpreter_wrapped_invocation_is_the_interpreter`.
        let rule = LockRule::substring("claude", "claude-code");
        assert!(!rule.matches("node /usr/local/bin/claude-code"));
    }

    // ---- LockManifest -----------------------------------------------------

    #[test]
    fn lock_manifest_empty_has_zero_rules() {
        assert_eq!(LockManifest::empty().rules().len(), 0);
    }

    #[test]
    fn lock_manifest_empty_has_current_version() {
        assert_eq!(LockManifest::empty().version(), LOCK_MANIFEST_VERSION);
    }

    #[test]
    fn lock_manifest_empty_never_matches_any_command() {
        assert!(LockManifest::empty().match_command("nvim").is_none());
    }

    #[test]
    fn lock_manifest_with_rule_builder_appends_rule() {
        let manifest = LockManifest::empty().with_rule(LockRule::exact("less", "less"));
        assert_eq!(manifest.rules().len(), 1);
    }

    #[test]
    fn lock_manifest_push_rule_appends_rule_in_place() {
        let mut manifest = LockManifest::empty();
        manifest.push_rule(LockRule::exact("fzf", "fzf"));
        assert_eq!(manifest.rules().len(), 1);
        assert_eq!(manifest.rules()[0].app_id, "fzf");
    }

    #[test]
    fn lock_manifest_new_constructor_sets_version_and_rules() {
        let manifest = LockManifest::new(7, vec![LockRule::exact("x", "x")]);
        assert_eq!(manifest.version(), 7);
        assert_eq!(manifest.rules().len(), 1);
    }

    #[test]
    fn lock_manifest_match_command_returns_first_matching_rule_in_order() {
        let manifest = LockManifest::empty()
            .with_rule(LockRule::prefix("first", "a"))
            .with_rule(LockRule::prefix("second", "ab"));
        let hit = manifest.match_command("abc").expect("must match");
        assert_eq!(hit.app_id, "first");
    }

    #[test]
    fn lock_manifest_match_command_returns_none_when_no_rule_matches() {
        let manifest = LockManifest::empty().with_rule(LockRule::exact("nvim", "nvim"));
        assert!(manifest.match_command("zsh").is_none());
    }

    #[test]
    fn lock_manifest_match_command_trims_whitespace_before_matching() {
        let manifest = LockManifest::empty().with_rule(LockRule::exact("nvim", "nvim"));
        assert!(manifest.match_command("  nvim  ").is_some());
    }

    #[test]
    fn lock_manifest_match_command_returns_none_for_empty_string() {
        let manifest = LockManifest::default_manifest();
        assert!(manifest.match_command("").is_none());
    }

    #[test]
    fn lock_manifest_match_command_returns_none_for_whitespace_only_string() {
        let manifest = LockManifest::default_manifest();
        assert!(manifest.match_command("   ").is_none());
    }

    #[test]
    fn lock_manifest_rules_accessor_exposes_declared_rules_in_order() {
        let manifest = LockManifest::empty()
            .with_rule(LockRule::exact("a", "a"))
            .with_rule(LockRule::exact("b", "b"));
        let ids: Vec<&str> = manifest.rules().iter().map(|rule| rule.app_id.as_str()).collect();
        assert_eq!(ids, vec!["a", "b"]);
    }

    #[test]
    fn lock_manifest_default_trait_impl_equals_default_manifest() {
        assert_eq!(LockManifest::default(), LockManifest::default_manifest());
    }

    // ---- default_manifest() app coverage -----------------------------------

    #[test]
    fn default_manifest_has_expected_version() {
        assert_eq!(LockManifest::default_manifest().version(), LOCK_MANIFEST_VERSION);
    }

    #[test]
    fn default_manifest_matches_nvim_bare_invocation() {
        let manifest = LockManifest::default_manifest();
        let hit = manifest.match_command("nvim").expect("must match");
        assert_eq!(hit.app_id, "nvim");
    }

    #[test]
    fn default_manifest_matches_nvim_with_file_argument() {
        let manifest = LockManifest::default_manifest();
        let hit = manifest.match_command("nvim src/main.rs").expect("must match");
        assert_eq!(hit.app_id, "nvim");
    }

    #[test]
    fn default_manifest_does_not_falsely_match_nvim_prefixed_binary_name() {
        let manifest = LockManifest::default_manifest();
        assert!(manifest.match_command("nvim-tree-explorer").is_none());
    }

    #[test]
    fn default_manifest_matches_lazygit() {
        let manifest = LockManifest::default_manifest();
        let hit = manifest.match_command("lazygit").expect("must match");
        assert_eq!(hit.app_id, "lazygit");
    }

    #[test]
    fn default_manifest_matches_claude_agent_tui() {
        let manifest = LockManifest::default_manifest();
        let hit = manifest.match_command("claude").expect("must match");
        assert_eq!(hit.app_id, "claude");
    }

    #[test]
    fn default_manifest_matches_pi_agent_tui() {
        let manifest = LockManifest::default_manifest();
        let hit = manifest.match_command("pi").expect("must match");
        assert_eq!(hit.app_id, "pi");
    }

    #[test]
    fn default_manifest_matches_codex_agent_tui() {
        let manifest = LockManifest::default_manifest();
        let hit = manifest.match_command("codex").expect("must match");
        assert_eq!(hit.app_id, "codex");
    }

    #[test]
    fn default_manifest_matches_less() {
        let manifest = LockManifest::default_manifest();
        let hit = manifest.match_command("less README.md").expect("must match");
        assert_eq!(hit.app_id, "less");
    }

    #[test]
    fn default_manifest_matches_fzf() {
        let manifest = LockManifest::default_manifest();
        let hit = manifest.match_command("fzf").expect("must match");
        assert_eq!(hit.app_id, "fzf");
    }

    #[test]
    fn default_manifest_matches_claude_code_wrapper_via_absolute_path_argv0() {
        // P6 LOW fix: the built-in `claude-code` rule is now `Argv0`-scoped
        // (`argv0_basename`), so a bare absolute-path invocation -- where
        // the executing program's basename genuinely IS `claude-code` --
        // still locks correctly.
        let manifest = LockManifest::default_manifest();
        let hit = manifest.match_command("/usr/local/bin/claude-code --resume").expect("must match");
        assert_eq!(hit.app_id, "claude");
    }

    #[test]
    fn default_manifest_does_not_match_claude_code_wrapped_by_an_interpreter() {
        // The corrected behavior for the old (vulnerable) fixture: `node`
        // is the program actually in the foreground, not `claude-code` --
        // see `argv0_basename_of_an_interpreter_wrapped_invocation_is_the_interpreter`.
        let manifest = LockManifest::default_manifest();
        assert!(manifest.match_command("node /usr/local/bin/claude-code").is_none());
    }

    #[test]
    fn default_manifest_does_not_lock_when_claude_code_is_a_git_log_search_argument() {
        // The concrete P6 LOW lock-DoS finding this fix closes: `claude-code`
        // appearing as a `git log` search argument must never lock the pane.
        let manifest = LockManifest::default_manifest();
        assert!(manifest.match_command("git log claude-code").is_none());
    }

    #[test]
    fn default_manifest_matches_nvim_argv0_even_with_a_git_log_lookalike_argument() {
        // FIX2 acceptance: `nvim file` (nvim IS argv0) locks; a command
        // that merely mentions an app name as an argument does not.
        let manifest = LockManifest::default_manifest();
        let hit = manifest.match_command("nvim file").expect("must match");
        assert_eq!(hit.app_id, "nvim");
    }

    #[test]
    fn default_manifest_does_not_match_unrelated_shell() {
        let manifest = LockManifest::default_manifest();
        assert!(manifest.match_command("zsh").is_none());
    }

    #[test]
    fn default_manifest_does_not_match_unrelated_editor() {
        assert!(LockManifest::default_manifest().match_command("emacs").is_none());
    }
}
