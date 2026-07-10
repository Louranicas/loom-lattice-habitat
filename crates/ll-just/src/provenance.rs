//! `provenance.toml`: the cwd-explicit provenance sidecar every vendored
//! `just --dump` fixture carries (P5-2, `SPEC_p5-ops-resolutions_LL20260707.md`
//! §2 — "the fix is cwd-explicit provenance, not merging the files"). A
//! classification always names which justfile it came from; this type is
//! the on-disk record of exactly how a given fixture was captured.

use serde::{Deserialize, Serialize};

use crate::error::JustError;

/// Records how a vendored `just --dump --dump-format json` fixture was
/// captured: from which directory, against which justfile, by which
/// command, and how many recipes it should contain — so the fixture and
/// its provenance can never silently drift apart (a hermetic test in this
/// crate asserts `recipe_count` against the sibling JSON fixture's actual
/// recipe count).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DumpProvenance {
    /// The working directory `just --dump` was run from.
    pub cwd: String,
    /// The absolute path of the justfile that was dumped.
    pub justfile_path: String,
    /// The exact command used to capture the fixture (e.g.
    /// `"just --dump --dump-format json"`).
    pub capture_method: String,
    /// The number of recipes the fixture should contain at capture time.
    pub recipe_count: usize,
}

impl DumpProvenance {
    /// Builds a new provenance record.
    #[must_use]
    pub fn new(
        cwd: impl Into<String>,
        justfile_path: impl Into<String>,
        capture_method: impl Into<String>,
        recipe_count: usize,
    ) -> Self {
        Self {
            cwd: cwd.into(),
            justfile_path: justfile_path.into(),
            capture_method: capture_method.into(),
            recipe_count,
        }
    }

    /// Parses a provenance record from TOML text.
    ///
    /// # Errors
    ///
    /// Returns [`JustError::InvalidToml`] if `text` is not well-formed
    /// `provenance.toml`.
    pub fn from_toml(text: &str) -> Result<Self, JustError> {
        toml::from_str(text).map_err(|e| JustError::InvalidToml(e.to_string()))
    }

    /// Serializes this provenance record to pretty-printed TOML.
    ///
    /// # Errors
    ///
    /// Returns [`JustError::TomlSerialize`] if serialization fails (only
    /// possible for pathological inputs the `toml` crate itself rejects).
    pub fn to_toml(&self) -> Result<String, JustError> {
        toml::to_string_pretty(self).map_err(|e| JustError::TomlSerialize(e.to_string()))
    }

    /// Returns `true` if `actual` (a live `JustDump::recipe_count()`)
    /// matches the count this provenance record was captured with —
    /// the cross-check that keeps the vendored fixture and its provenance
    /// sidecar from silently drifting apart.
    #[must_use]
    pub fn matches_recipe_count(&self, actual: usize) -> bool {
        self.recipe_count == actual
    }

    /// Returns `true` if `justfile_path` begins with `cwd` — a structural
    /// sanity check that the recorded cwd is at least a plausible ancestor
    /// of the recorded justfile path (does not prove the pairing is
    /// correct, only that it is not obviously self-contradictory).
    #[must_use]
    pub fn justfile_path_under_cwd(&self) -> bool {
        self.justfile_path.starts_with(&self.cwd)
    }
}

#[cfg(test)]
mod tests {
    use super::DumpProvenance;
    use crate::error::JustError;

    fn sample() -> DumpProvenance {
        DumpProvenance::new(
            "/home/louranicas/claude-code-workspace",
            "/home/louranicas/claude-code-workspace/justfile",
            "just --dump --dump-format json",
            149,
        )
    }

    #[test]
    fn new_sets_all_fields() {
        let p = sample();
        assert_eq!(p.cwd, "/home/louranicas/claude-code-workspace");
        assert_eq!(p.justfile_path, "/home/louranicas/claude-code-workspace/justfile");
        assert_eq!(p.capture_method, "just --dump --dump-format json");
        assert_eq!(p.recipe_count, 149);
    }

    #[test]
    fn to_toml_then_from_toml_roundtrips() {
        let p = sample();
        let toml_text = p.to_toml().expect("serializes");
        let back = DumpProvenance::from_toml(&toml_text).expect("parses");
        assert_eq!(back, p);
    }

    #[test]
    fn to_toml_contains_every_field_name() {
        let toml_text = sample().to_toml().expect("serializes");
        for field in ["cwd", "justfile_path", "capture_method", "recipe_count"] {
            assert!(toml_text.contains(field), "missing field '{field}' in serialized TOML");
        }
    }

    #[test]
    fn from_toml_rejects_malformed_text() {
        let err = DumpProvenance::from_toml("this is not = [valid toml").expect_err("must fail");
        assert!(matches!(err, JustError::InvalidToml(_)));
    }

    #[test]
    fn from_toml_rejects_missing_field() {
        let text = r#"
            cwd = "/tmp"
            justfile_path = "/tmp/justfile"
            capture_method = "just --dump --dump-format json"
        "#;
        let err = DumpProvenance::from_toml(text).expect_err("missing recipe_count must fail");
        assert!(matches!(err, JustError::InvalidToml(_)));
    }

    #[test]
    fn from_toml_rejects_wrong_type_for_recipe_count() {
        let text = r#"
            cwd = "/tmp"
            justfile_path = "/tmp/justfile"
            capture_method = "just --dump"
            recipe_count = "not-a-number"
        "#;
        assert!(DumpProvenance::from_toml(text).is_err());
    }

    #[test]
    fn matches_recipe_count_true_on_exact_match() {
        assert!(sample().matches_recipe_count(149));
    }

    #[test]
    fn matches_recipe_count_false_on_mismatch() {
        assert!(!sample().matches_recipe_count(150));
    }

    #[test]
    fn matches_recipe_count_false_on_zero_when_nonzero_recorded() {
        assert!(!sample().matches_recipe_count(0));
    }

    #[test]
    fn justfile_path_under_cwd_true_for_well_formed_pairing() {
        assert!(sample().justfile_path_under_cwd());
    }

    #[test]
    fn justfile_path_under_cwd_false_for_mismatched_pairing() {
        let p = DumpProvenance::new("/home/other", "/home/louranicas/claude-code-workspace/justfile", "just --dump", 149);
        assert!(!p.justfile_path_under_cwd());
    }

    #[test]
    fn equality_is_structural() {
        assert_eq!(sample(), sample());
    }

    #[test]
    fn inequality_when_recipe_count_differs() {
        let a = sample();
        let b = DumpProvenance::new(a.cwd.clone(), a.justfile_path.clone(), a.capture_method.clone(), 1);
        assert_ne!(a, b);
    }

    #[test]
    fn from_toml_tolerates_extra_unknown_fields() {
        let text = r#"
            cwd = "/tmp"
            justfile_path = "/tmp/justfile"
            capture_method = "just --dump --dump-format json"
            recipe_count = 3
            note = "extra field toml should ignore"
        "#;
        assert!(DumpProvenance::from_toml(text).is_ok());
    }

    #[test]
    fn parses_the_real_vendored_provenance_sidecar() {
        let text = include_str!("../tests/fixtures/provenance.toml");
        let provenance = DumpProvenance::from_toml(text).expect("vendored provenance.toml parses");
        assert_eq!(provenance.cwd, "/home/louranicas/claude-code-workspace");
        assert_eq!(provenance.justfile_path, "/home/louranicas/claude-code-workspace/justfile");
        assert_eq!(provenance.capture_method, "just --dump --dump-format json");
        assert_eq!(provenance.recipe_count, 149);
    }

    #[test]
    fn vendored_provenance_sidecar_matches_vendored_json_fixture_recipe_count() {
        use crate::dump::JustDump;
        let provenance_text = include_str!("../tests/fixtures/provenance.toml");
        let provenance = DumpProvenance::from_toml(provenance_text).expect("parses");
        let dump_json = include_str!("../tests/fixtures/outer-justfile-dump.json");
        let dump = JustDump::parse(dump_json).expect("parses");
        assert!(
            provenance.matches_recipe_count(dump.recipe_count()),
            "provenance.toml recipe_count ({}) drifted from the live fixture's actual count ({})",
            provenance.recipe_count,
            dump.recipe_count()
        );
    }

    #[test]
    fn vendored_provenance_sidecar_justfile_path_under_its_own_cwd() {
        let text = include_str!("../tests/fixtures/provenance.toml");
        let provenance = DumpProvenance::from_toml(text).expect("parses");
        assert!(provenance.justfile_path_under_cwd());
    }

    #[test]
    fn capture_method_is_the_documented_just_dump_invocation() {
        let text = include_str!("../tests/fixtures/provenance.toml");
        let provenance = DumpProvenance::from_toml(text).expect("parses");
        assert_eq!(provenance.capture_method, "just --dump --dump-format json");
    }

    #[test]
    fn new_accepts_zero_recipe_count() {
        let p = DumpProvenance::new("/tmp", "/tmp/justfile", "just --dump", 0);
        assert_eq!(p.recipe_count, 0);
        assert!(p.matches_recipe_count(0));
    }

    #[test]
    fn to_toml_is_deterministic() {
        let p = sample();
        assert_eq!(p.to_toml().expect("serializes"), p.to_toml().expect("serializes"));
    }

    #[test]
    fn clone_produces_equal_value() {
        let p = sample();
        let cloned = p.clone();
        assert_eq!(p, cloned);
    }
}
