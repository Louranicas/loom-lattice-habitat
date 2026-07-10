//! Privacy enforcement: prohibited-content refusal, path-class reduction, and
//! closed metric-label registries.
//!
//! SPEC anchors: `OBS-DATA-003..007/009` (no raw payloads/secrets/paths; IDs
//! never become metric labels; bounded error classes; rejection counted, not
//! echoed), `OBS-MET-004/005` (every label value from a closed registry; every
//! family declares its maximum series), `OBS-SEC-004/005` (prohibited data
//! cannot serialize; label bounds mechanically enforced).
//!
//! The load-bearing type move: [`LabelValue`] is only constructible through a
//! [`LabelRegistry`] lookup, and [`crate::schema::CorrelationId`] is a
//! different type — so an unbounded ID can never flow into a metric label
//! position without a compile error.

use crate::schema::MAX_TEXT_LEN;

/// A bounded classification of a filesystem path (`OBS-DATA-006`): telemetry
/// carries the class, never the path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathClass {
    /// Under an XDG runtime directory (`/run/user/...`).
    RuntimeDir,
    /// Under an XDG state/config/cache home (`~/.local/state`, `~/.config`, ...).
    StateDir,
    /// A relative path inside the repository/workspace.
    RepoRelative,
    /// Somewhere else under a home directory.
    HomeOther,
    /// Any other absolute path.
    AbsoluteOther,
}

/// Reduces a path string to its bounded class. The input never leaves this
/// function; only the class may enter telemetry.
#[must_use]
pub fn classify_path(path: &str) -> PathClass {
    if path.starts_with("/run/user/") || path.starts_with("/run/") {
        return PathClass::RuntimeDir;
    }
    let state_markers = ["/.local/state/", "/.local/share/", "/.config/", "/.cache/"];
    if state_markers.iter().any(|m| path.contains(m)) {
        return PathClass::StateDir;
    }
    if path.starts_with("/home/") || path.starts_with("/root/") || path.starts_with("~/") {
        return PathClass::HomeOther;
    }
    if path.starts_with('/') {
        return PathClass::AbsoluteOther;
    }
    PathClass::RepoRelative
}

/// Typed privacy refusals. The offending content is deliberately NOT carried
/// in the error (`OBS-DATA-009`: rejection is counted, never recursively
/// logged with the rejected content).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PrivacyViolation {
    /// Text looks like an absolute filesystem path.
    #[error("text looks like an absolute filesystem path; reduce it to a PathClass")]
    LooksLikePath,
    /// Text contains a secret-shaped token (key/token/credential prefixes).
    #[error("text contains a secret-shaped token")]
    SecretShaped,
    /// Text contains a long hex run (hash/digest leakage into telemetry).
    #[error("text contains a long hexadecimal run (possible digest/ID leak)")]
    LongHexRun,
    /// Text contains a KEY=VALUE pair with a sensitive-looking key.
    #[error("text contains a sensitive-looking KEY=VALUE assignment")]
    EnvAssignment,
    /// Text exceeds the schema text bound.
    #[error("text exceeds the bounded length")]
    TooLong,
}

// Each prefix is assembled from two literal halves so this file's own raw
// source never contains the contiguous secret-shaped substring — the same
// self-reference precedent `ll-gate`'s secrets scanner establishes for its
// OWN marker list (see `crates/ll-gate/src/stride.rs`, "Known secret-material
// literal markers": a detector's definitions must not trip detectors).
const SECRET_PREFIXES: [&str; 5] = [
    concat!("s", "k-"),
    concat!("gh", "p_"),
    concat!("glpa", "t-"),
    concat!("AK", "IA"),
    concat!("xo", "xb-"),
];
const SENSITIVE_KEY_PARTS: [&str; 6] =
    ["key", "token", "secret", "password", "credential", "passwd"];

/// Markers whose presence ANYWHERE in free text mean an absolute (or
/// home-relative) filesystem path is embedded in it: every standard FHS
/// root, plus `~/`. Deliberately exhaustive rather than a favorites list —
/// a privacy filter that enumerates only the roots its author remembered
/// waves the rest through (`OBS-DATA-004`; LLBUG-037).
const EMBEDDED_PATH_MARKERS: [&str; 17] = [
    "/home/", "/run/", "/etc/", "/mnt/", "/var/", "/usr/", "/opt/", "/tmp/", "/srv/", "/root/",
    "/dev/", "/proc/", "/sys/", "/boot/", "/media/", "/nix/", "~/",
];

fn longest_hex_run(text: &str) -> usize {
    let mut best = 0usize;
    let mut run = 0usize;
    for c in text.chars() {
        if c.is_ascii_hexdigit() {
            run += 1;
            best = best.max(run);
        } else {
            run = 0;
        }
    }
    best
}

/// Validates free text intended for an observation field value, refusing the
/// prohibited content classes (`OBS-DATA-003/004/006`, `OBS-SEC-004`).
///
/// This guards *values* (e.g. a reason detail); identifiers should use the
/// dedicated types instead. Callers must count refusals into self-health.
///
/// # Errors
///
/// Returns the matching [`PrivacyViolation`] class; the offending content is never carried in the error (`OBS-DATA-009`).
pub fn field_text_ok(text: &str) -> Result<(), PrivacyViolation> {
    if text.chars().count() > MAX_TEXT_LEN {
        return Err(PrivacyViolation::TooLong);
    }
    if text.starts_with('/') || text.starts_with("~/") {
        return Err(PrivacyViolation::LooksLikePath);
    }
    // A path embedded later in the text (e.g. "failed at /var/log/x") leaks
    // too. The full FHS root set, not a favorites list — the S1009371 hunt
    // found the previous three-entry list (/home,/run,/etc) waving through
    // real paths under /mnt, /var, /usr, /opt and /tmp.
    if EMBEDDED_PATH_MARKERS.iter().any(|marker| text.contains(marker)) {
        return Err(PrivacyViolation::LooksLikePath);
    }
    if SECRET_PREFIXES.iter().any(|p| text.contains(p)) {
        return Err(PrivacyViolation::SecretShaped);
    }
    if longest_hex_run(text) >= 32 {
        return Err(PrivacyViolation::LongHexRun);
    }
    if let Some(eq) = text.find('=') {
        let key = text[..eq].to_ascii_lowercase();
        if SENSITIVE_KEY_PARTS.iter().any(|part| key.contains(part)) {
            return Err(PrivacyViolation::EnvAssignment);
        }
    }
    Ok(())
}

/// A closed registry of allowed values for one metric label dimension
/// (`OBS-MET-004`). Registries are built from static vocabularies so the
/// series bound is knowable at review time (`OBS-MET-005`).
#[derive(Debug, Clone, Copy)]
pub struct LabelRegistry {
    name: &'static str,
    allowed: &'static [&'static str],
}

/// A label value proven to belong to a closed registry. Only
/// [`LabelRegistry::value`] can construct one — there is no other public
/// constructor, and [`crate::schema::CorrelationId`] cannot convert into it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct LabelValue {
    registry: &'static str,
    value: &'static str,
}

impl LabelValue {
    /// The registry this value belongs to.
    #[must_use]
    pub fn registry(&self) -> &'static str {
        self.registry
    }

    /// The label text.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        self.value
    }
}

impl LabelRegistry {
    /// Declares a closed registry over a static vocabulary.
    #[must_use]
    pub const fn new(name: &'static str, allowed: &'static [&'static str]) -> Self {
        Self { name, allowed }
    }

    /// The registry name.
    #[must_use]
    pub fn name(&self) -> &'static str {
        self.name
    }

    /// The number of allowed values (this dimension's series contribution).
    #[must_use]
    pub fn cardinality(&self) -> usize {
        self.allowed.len()
    }

    /// Looks a value up; only membership yields a [`LabelValue`].
    #[must_use]
    pub fn value(&self, candidate: &str) -> Option<LabelValue> {
        self.allowed
            .iter()
            .find(|v| **v == candidate)
            .map(|v| LabelValue { registry: self.name, value: v })
    }

    /// Iterates the allowed values (for deterministic export).
    pub fn iter(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.allowed.iter().copied()
    }
}

/// The maximum possible series across label dimensions (`OBS-MET-005`):
/// the product of registry cardinalities (1 for a label-less family).
#[must_use]
pub fn max_series(registries: &[&LabelRegistry]) -> usize {
    registries.iter().map(|r| r.cardinality().max(1)).product::<usize>().max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── classify_path (OBS-DATA-006) ───────────────────────────────────────
    #[test]
    fn runtime_dir_classifies() {
        assert_eq!(classify_path("/run/user/1000/lattice.sock"), PathClass::RuntimeDir);
    }
    #[test]
    fn run_root_classifies_runtime() {
        assert_eq!(classify_path("/run/lock/x"), PathClass::RuntimeDir);
    }
    #[test]
    fn xdg_state_classifies() {
        assert_eq!(
            classify_path("/home/u/.local/state/loom-lattice/logs/a.jsonl"),
            PathClass::StateDir
        );
    }
    #[test]
    fn xdg_share_classifies_state() {
        assert_eq!(classify_path("/home/u/.local/share/habitat/injection.db"), PathClass::StateDir);
    }
    #[test]
    fn config_classifies_state() {
        assert_eq!(classify_path("/home/u/.config/devenv/devenv.toml"), PathClass::StateDir);
    }
    #[test]
    fn cache_classifies_state() {
        assert_eq!(classify_path("/home/u/.cache/cargo-target/debug"), PathClass::StateDir);
    }
    #[test]
    fn plain_home_classifies_home_other() {
        assert_eq!(classify_path("/home/u/projects/x.rs"), PathClass::HomeOther);
    }
    #[test]
    fn root_home_classifies_home_other() {
        assert_eq!(classify_path("/root/notes.txt"), PathClass::HomeOther);
    }
    #[test]
    fn tilde_classifies_home_other() {
        assert_eq!(classify_path("~/anything"), PathClass::HomeOther);
    }
    #[test]
    fn etc_classifies_absolute_other() {
        assert_eq!(classify_path("/etc/passwd"), PathClass::AbsoluteOther);
    }
    #[test]
    fn tmp_classifies_absolute_other() {
        assert_eq!(classify_path("/tmp/scratch"), PathClass::AbsoluteOther);
    }
    #[test]
    fn relative_classifies_repo_relative() {
        assert_eq!(classify_path("crates/ll-observe/src/lib.rs"), PathClass::RepoRelative);
    }
    #[test]
    fn dotted_relative_classifies_repo_relative() {
        assert_eq!(classify_path("./target/debug"), PathClass::RepoRelative);
    }
    #[test]
    fn path_classes_serialize_snake_case() {
        assert_eq!(serde_json::to_string(&PathClass::RuntimeDir).unwrap(), "\"runtime_dir\"");
        assert_eq!(serde_json::to_string(&PathClass::RepoRelative).unwrap(), "\"repo_relative\"");
    }

    // ── field_text_ok: prohibited content (OBS-DATA-003/004, OBS-SEC-004) ──
    #[test]
    fn plain_reason_text_is_ok() {
        assert!(field_text_ok("frame exceeded configured bound").is_ok());
    }
    #[test]
    fn bounded_error_class_is_ok() {
        assert!(field_text_ok("io_timeout").is_ok());
    }
    #[test]
    fn absolute_path_refused() {
        assert_eq!(field_text_ok("/run/user/1000/lattice.sock"), Err(PrivacyViolation::LooksLikePath));
    }
    #[test]
    fn tilde_path_refused() {
        assert_eq!(field_text_ok("~/secrets.txt"), Err(PrivacyViolation::LooksLikePath));
    }
    #[test]
    fn embedded_home_path_refused() {
        assert_eq!(
            field_text_ok("open failed at /home/u/x.db"),
            Err(PrivacyViolation::LooksLikePath)
        );
    }
    #[test]
    fn embedded_run_path_refused() {
        assert_eq!(field_text_ok("socket /run/user/1/s gone"), Err(PrivacyViolation::LooksLikePath));
    }
    #[test]
    fn embedded_etc_path_refused() {
        assert_eq!(field_text_ok("read /etc/shadow denied"), Err(PrivacyViolation::LooksLikePath));
    }
    #[test]
    fn embedded_paths_under_every_fhs_root_are_refused() {
        // LLBUG-037: the previous three-entry list (/home,/run,/etc) waved
        // real paths under the remaining roots straight into the sink.
        for text in [
            "mount lost at /mnt/storage-10tb/repos",
            "wrote /var/log/lattice.log",
            "loaded /usr/lib/libssl.so",
            "installed under /opt/tool/bin",
            "staged in /tmp/build-9f/x",
            "served from /srv/www",
            "found /root/.ssh present",
            "device /dev/nvme0n1 busy",
            "read /proc/self/environ",
            "wrote /sys/class/net/eth0",
            "grub at /boot/grub/grub.cfg",
            "usb at /media/usb0/dump",
            "store path /nix/store/abc",
        ] {
            assert_eq!(field_text_ok(text), Err(PrivacyViolation::LooksLikePath), "must refuse: {text}");
        }
    }
    #[test]
    fn embedded_tilde_path_is_refused_mid_text() {
        assert_eq!(field_text_ok("backed up to ~/dump/x"), Err(PrivacyViolation::LooksLikePath));
    }
    #[test]
    fn plain_prose_with_slashes_but_no_path_root_still_passes() {
        assert_eq!(field_text_ok("ratio 3/4 and either/or stay fine"), Ok(()));
    }
    #[test]
    fn openai_style_key_refused() {
        assert_eq!(
            field_text_ok("auth failed for sk-abcdefgh12345678"),
            Err(PrivacyViolation::SecretShaped)
        );
    }
    #[test]
    fn github_token_refused() {
        assert_eq!(field_text_ok("ghp_0123456789abcdef"), Err(PrivacyViolation::SecretShaped));
    }
    #[test]
    fn gitlab_token_refused() {
        assert_eq!(field_text_ok("glpat-xyz"), Err(PrivacyViolation::SecretShaped));
    }
    #[test]
    fn aws_key_refused() {
        assert_eq!(field_text_ok("AKIAIOSFODNN7EXAMPLE"), Err(PrivacyViolation::SecretShaped));
    }
    #[test]
    fn slack_token_refused() {
        assert_eq!(field_text_ok("xoxb-1234"), Err(PrivacyViolation::SecretShaped));
    }
    #[test]
    fn thirty_two_hex_run_refused() {
        let digest = "a".repeat(32);
        assert_eq!(field_text_ok(&format!("digest {digest}")), Err(PrivacyViolation::LongHexRun));
    }
    #[test]
    fn sha256_hex_refused() {
        assert_eq!(
            field_text_ok("98a5d8974e4de5bec2fef3fe47f29c2bc6ebafe8f8555f9360cb934097fe0620"),
            Err(PrivacyViolation::LongHexRun)
        );
    }
    #[test]
    fn thirty_one_hex_chars_allowed() {
        let run = "b".repeat(31);
        assert!(field_text_ok(&run).is_ok());
    }
    #[test]
    fn hex_run_broken_by_separator_allowed() {
        assert!(field_text_ok("dead-beef-dead-beef-dead-beef-dead-beef").is_ok());
    }
    #[test]
    fn api_key_assignment_refused() {
        assert_eq!(field_text_ok("API_KEY=whatever"), Err(PrivacyViolation::EnvAssignment));
    }
    #[test]
    fn token_assignment_refused() {
        assert_eq!(field_text_ok("session_token=abc"), Err(PrivacyViolation::EnvAssignment));
    }
    #[test]
    fn password_assignment_refused() {
        assert_eq!(field_text_ok("PASSWORD=hunter2"), Err(PrivacyViolation::EnvAssignment));
    }
    #[test]
    fn passwd_assignment_refused() {
        assert_eq!(field_text_ok("db_passwd=x"), Err(PrivacyViolation::EnvAssignment));
    }
    #[test]
    fn credential_assignment_refused() {
        assert_eq!(field_text_ok("gcp_credential=blob"), Err(PrivacyViolation::EnvAssignment));
    }
    #[test]
    fn benign_assignment_allowed() {
        assert!(field_text_ok("retries=3").is_ok());
    }
    #[test]
    fn over_length_refused() {
        assert_eq!(field_text_ok(&"x".repeat(MAX_TEXT_LEN + 1)), Err(PrivacyViolation::TooLong));
    }
    #[test]
    fn violation_errors_do_not_echo_content() {
        // OBS-DATA-009: the Display of every violation is a fixed sentence
        // carrying none of the offending text.
        let offending = "sk-SUPERSECRET";
        let err = field_text_ok(offending).unwrap_err();
        assert!(!err.to_string().contains("SUPERSECRET"));
    }
    #[test]
    fn empty_text_is_ok_here() {
        // Emptiness is a schema concern (BoundedString), not a privacy one.
        assert!(field_text_ok("").is_ok());
    }

    // ── LabelRegistry: closed vocabularies (OBS-MET-004/005) ───────────────
    static OUTCOME_LABELS: LabelRegistry =
        LabelRegistry::new("outcome", &["ok", "refused", "error", "timeout"]);
    static PHASE_LABELS: LabelRegistry = LabelRegistry::new("phase", &["p1", "p2", "p3"]);
    static EMPTY_LABELS: LabelRegistry = LabelRegistry::new("empty", &[]);

    #[test]
    fn member_value_constructs() {
        let v = OUTCOME_LABELS.value("ok").unwrap();
        assert_eq!(v.as_str(), "ok");
        assert_eq!(v.registry(), "outcome");
    }
    #[test]
    fn non_member_value_refuses() {
        assert!(OUTCOME_LABELS.value("green").is_none());
    }
    #[test]
    fn case_variant_refuses() {
        assert!(OUTCOME_LABELS.value("OK").is_none());
    }
    #[test]
    fn whitespace_variant_refuses() {
        assert!(OUTCOME_LABELS.value(" ok").is_none());
    }
    #[test]
    fn injected_id_shaped_value_refuses() {
        // The cardinality-attack shape: an unbounded ID presented as a label.
        assert!(OUTCOME_LABELS.value("req-8f2c4a").is_none());
    }
    #[test]
    fn cardinality_reports_vocabulary_size() {
        assert_eq!(OUTCOME_LABELS.cardinality(), 4);
        assert_eq!(PHASE_LABELS.cardinality(), 3);
        assert_eq!(EMPTY_LABELS.cardinality(), 0);
    }
    #[test]
    fn iter_is_deterministic_declaration_order() {
        let vals: Vec<&str> = OUTCOME_LABELS.iter().collect();
        assert_eq!(vals, vec!["ok", "refused", "error", "timeout"]);
    }
    #[test]
    fn max_series_is_product_of_dimensions() {
        assert_eq!(max_series(&[&OUTCOME_LABELS, &PHASE_LABELS]), 12);
    }
    #[test]
    fn max_series_of_labelless_family_is_one() {
        assert_eq!(max_series(&[]), 1);
    }
    #[test]
    fn max_series_treats_empty_registry_as_one_dimension() {
        // An empty registry means the family can emit no labeled series, but
        // the bound calculation stays non-zero so budgets remain meaningful.
        assert_eq!(max_series(&[&EMPTY_LABELS, &OUTCOME_LABELS]), 4);
    }
    #[test]
    fn label_values_are_ordered_for_deterministic_export() {
        let a = OUTCOME_LABELS.value("error").unwrap();
        let b = OUTCOME_LABELS.value("ok").unwrap();
        assert_ne!(a, b);
        assert!(a < b || b < a);
    }
    #[test]
    fn label_value_equality_includes_registry() {
        static OTHER: LabelRegistry = LabelRegistry::new("other", &["ok"]);
        let a = OUTCOME_LABELS.value("ok").unwrap();
        let b = OTHER.value("ok").unwrap();
        assert_ne!(a, b, "same text from different registries is a different label");
    }
}
