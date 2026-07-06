//! T3.1: the TOML detection-rule format -- [`DetectionManifest`], [`Rule`],
//! [`Matcher`], and [`Region`]. Parsing here is PURE
//! ([`DetectionManifest::parse`] takes a `&str`, never touches the
//! filesystem); the four clean-room `manifests/agents/*.toml` files this
//! crate's tests embed via `include_str!` are the only concrete instances
//! of this format in the repo (`DESIGN_P3.md` §T3.1, G6 clean-room law).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::manifests::snapshot::AgentState;

/// The largest raw manifest TOML text [`DetectionManifest::parse`] will
/// even attempt to hand to the `toml` parser, in bytes.
///
/// Root-cause fix (cross-family security review, LL-GENESIS P3): without
/// this cap, a hostile manifest could force arbitrary parser/memory
/// amplification work before any of this module's semantic rejections ever
/// run. `262_144` (256 KiB) is chosen as a generous-but-bounded ceiling: the
/// four real clean-room manifests this crate ships
/// (`manifests/agents/{claude-code,codex,pi,opencode}.toml`) are all under
/// 3 KiB, so this cap leaves roughly 90x headroom for legitimate growth
/// while still making the parser's worst-case input size attacker-bounded,
/// not attacker-sized.
const MAX_MANIFEST_BYTES: usize = 262_144;

/// The largest number of `[[rules]]` entries a single manifest may declare.
///
/// Paired with [`MAX_MATCHERS`] to bound total per-manifest evaluation work
/// at `MAX_RULES * MAX_MATCHERS` matcher checks, regardless of how large an
/// attacker-supplied manifest claims to be. The four shipped clean-room
/// manifests each declare 7 rules; `512` leaves generous headroom.
const MAX_RULES: usize = 512;

/// The largest number of matchers a single `[[rules]]` entry may declare.
///
/// See [`MAX_RULES`]. The four shipped clean-room manifests each declare at
/// most 2 matchers per rule; `64` leaves generous headroom.
const MAX_MATCHERS: usize = 64;

/// Which [`PaneSnapshot`](crate::manifests::snapshot::PaneSnapshot) field a
/// [`Matcher`] reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Region {
    /// [`PaneSnapshot::osc_title`](crate::manifests::snapshot::PaneSnapshot::osc_title).
    OscTitle,
    /// [`PaneSnapshot::prompt_box_body`](crate::manifests::snapshot::PaneSnapshot::prompt_box_body).
    PromptBoxBody,
    /// [`PaneSnapshot::bottom_non_empty_lines`](crate::manifests::snapshot::PaneSnapshot::bottom_non_empty_lines).
    BottomNonEmptyLines,
    /// [`PaneSnapshot::spinner_text`](crate::manifests::snapshot::PaneSnapshot::spinner_text).
    SpinnerText,
}

impl Region {
    /// Every [`Region`] variant, in declaration order.
    pub const ALL: [Region; 4] = [
        Self::OscTitle,
        Self::PromptBoxBody,
        Self::BottomNonEmptyLines,
        Self::SpinnerText,
    ];

    /// Returns the canonical `snake_case` wire string for this region (the
    /// same token the four clean-room manifests write as `region = "..."`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OscTitle => "osc_title",
            Self::PromptBoxBody => "prompt_box_body",
            Self::BottomNonEmptyLines => "bottom_non_empty_lines",
            Self::SpinnerText => "spinner_text",
        }
    }
}

impl std::fmt::Display for Region {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A single, regex-free structural test bound to one [`Region`].
///
/// No `regex` crate is in the workspace dependency tree (G6/house law) --
/// every [`Matcher`] is one of these four whole-string operations,
/// evaluated by [`crate::manifests::engine`] against each line the bound
/// [`Region`] currently holds (a match fires if ANY line in the region
/// satisfies the operation).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Matcher {
    /// A region line must equal `value` exactly.
    Equals {
        /// Which snapshot field to read.
        region: Region,
        /// The exact string a line must equal.
        value: String,
    },
    /// A region line must contain `value` as a substring.
    Contains {
        /// Which snapshot field to read.
        region: Region,
        /// The substring a line must contain.
        value: String,
    },
    /// A region line must start with `value`.
    Prefix {
        /// Which snapshot field to read.
        region: Region,
        /// The prefix a line must start with.
        value: String,
    },
    /// A region line must end with `value`.
    Suffix {
        /// Which snapshot field to read.
        region: Region,
        /// The suffix a line must end with.
        value: String,
    },
}

impl Matcher {
    /// Returns the [`Region`] this matcher reads.
    #[must_use]
    pub fn region(&self) -> Region {
        match self {
            Self::Equals { region, .. }
            | Self::Contains { region, .. }
            | Self::Prefix { region, .. }
            | Self::Suffix { region, .. } => *region,
        }
    }

    /// Returns the comparison value this matcher tests lines against.
    #[must_use]
    pub fn value(&self) -> &str {
        match self {
            Self::Equals { value, .. }
            | Self::Contains { value, .. }
            | Self::Prefix { value, .. }
            | Self::Suffix { value, .. } => value,
        }
    }

    /// Returns `true` if this matcher's `value` is empty AND its kind is
    /// one that would then match unconditionally against any non-empty
    /// region line (`Contains`, `Prefix`, `Suffix`). `Equals` is excluded:
    /// `value = ""` meaningfully asserts the line itself is empty, which
    /// is not a degenerate always-true condition.
    #[must_use]
    fn is_trivially_satisfiable(&self) -> bool {
        matches!(self, Self::Contains { .. } | Self::Prefix { .. } | Self::Suffix { .. })
            && self.value().is_empty()
    }
}

/// One prioritized detection rule: fires only when every one of its
/// [`Matcher`]s matches the current snapshot (AND semantics; see
/// [`crate::manifests::engine::evaluate`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Rule {
    /// This rule's priority; among all rules whose matchers all match, the
    /// numerically HIGHEST priority wins (ties broken by declaration order
    /// -- see [`crate::manifests::engine::evaluate`]).
    pub priority: i64,
    /// The [`AgentState`] this rule declares when it fires.
    pub state: AgentState,
    /// The matchers that must ALL match for this rule to fire. A manifest
    /// with an empty list here is rejected by [`DetectionManifest::parse`]
    /// (a rule with zero matchers would fire unconditionally, silently
    /// masking every lower-priority rule).
    pub matchers: Vec<Matcher>,
}

/// A parsed `manifests/agents/<agent_id>.toml` detection manifest: an
/// agent identity plus its ordered set of [`Rule`]s.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DetectionManifest {
    /// The agent CLI this manifest describes (matches the file stem, e.g.
    /// `"claude-code"`).
    pub agent_id: String,
    /// The manifest's rules, in declaration order -- the order
    /// [`crate::manifests::engine::evaluate`]'s stable tie-break reads.
    pub rules: Vec<Rule>,
}

impl DetectionManifest {
    /// Parses and validates a detection-manifest TOML document from its
    /// text. PURE -- no filesystem access; callers own loading the file.
    ///
    /// # Errors
    ///
    /// Returns [`ManifestError::TooLarge`] if `text` exceeds
    /// [`MAX_MANIFEST_BYTES`] (checked BEFORE the TOML parser ever runs, so
    /// an oversized hostile manifest cannot force parser/memory
    /// amplification work), [`ManifestError::Toml`] on malformed TOML,
    /// [`ManifestError::EmptyAgentId`] / [`ManifestError::EmptyRules`] if
    /// the required top-level fields are empty,
    /// [`ManifestError::TooManyRules`] if the manifest declares more than
    /// [`MAX_RULES`] rules, [`ManifestError::EmptyMatchers`] if any rule
    /// declares zero matchers, [`ManifestError::TooManyMatchers`] if any
    /// rule declares more than [`MAX_MATCHERS`] matchers, or
    /// [`ManifestError::TriviallySatisfiableMatcher`] if a
    /// `contains`/`prefix`/`suffix` matcher's `value` is empty (which
    /// would match unconditionally).
    pub fn parse(text: &str) -> Result<Self, ManifestError> {
        if text.len() > MAX_MANIFEST_BYTES {
            return Err(ManifestError::TooLarge {
                bytes: text.len(),
                max: MAX_MANIFEST_BYTES,
            });
        }
        let manifest: DetectionManifest =
            toml::from_str(text).map_err(|err| ManifestError::Toml(err.to_string()))?;
        if manifest.agent_id.trim().is_empty() {
            return Err(ManifestError::EmptyAgentId);
        }
        if manifest.rules.is_empty() {
            return Err(ManifestError::EmptyRules);
        }
        if manifest.rules.len() > MAX_RULES {
            return Err(ManifestError::TooManyRules {
                count: manifest.rules.len(),
                max: MAX_RULES,
            });
        }
        for (index, rule) in manifest.rules.iter().enumerate() {
            if rule.matchers.is_empty() {
                return Err(ManifestError::EmptyMatchers { index });
            }
            if rule.matchers.len() > MAX_MATCHERS {
                return Err(ManifestError::TooManyMatchers {
                    rule_index: index,
                    count: rule.matchers.len(),
                    max: MAX_MATCHERS,
                });
            }
            for matcher in &rule.matchers {
                if matcher.is_trivially_satisfiable() {
                    return Err(ManifestError::TriviallySatisfiableMatcher {
                        rule_index: index,
                        region: matcher.region(),
                    });
                }
            }
        }
        Ok(manifest)
    }
}

/// Errors returned while parsing or validating a [`DetectionManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ManifestError {
    /// The raw manifest text exceeded [`MAX_MANIFEST_BYTES`] -- refused
    /// before the TOML parser ever ran, so an oversized hostile manifest
    /// cannot force parser/memory amplification work.
    #[error("manifest text is {bytes} bytes, exceeding the {max}-byte cap")]
    TooLarge {
        /// The offending text's actual byte length.
        bytes: usize,
        /// The cap that was exceeded ([`MAX_MANIFEST_BYTES`]).
        max: usize,
    },
    /// The manifest text failed to parse as TOML at all.
    #[error("failed to parse manifest TOML: {0}")]
    Toml(String),
    /// The top-level `agent_id` field was empty or whitespace-only.
    #[error("manifest `agent_id` must not be empty")]
    EmptyAgentId,
    /// The manifest declared zero `[[rules]]` entries.
    #[error("manifest must declare at least one rule")]
    EmptyRules,
    /// The manifest declared more than [`MAX_RULES`] rules.
    #[error("manifest declares {count} rules, exceeding the {max}-rule cap")]
    TooManyRules {
        /// The manifest's actual rule count.
        count: usize,
        /// The cap that was exceeded ([`MAX_RULES`]).
        max: usize,
    },
    /// A rule declared zero matchers (would fire unconditionally).
    #[error("rule at index {index} has zero matchers (would fire unconditionally)")]
    EmptyMatchers {
        /// Index of the offending rule.
        index: usize,
    },
    /// A rule declared more than [`MAX_MATCHERS`] matchers.
    #[error("rule at index {rule_index} declares {count} matchers, exceeding the {max}-matcher cap")]
    TooManyMatchers {
        /// Index of the offending rule.
        rule_index: usize,
        /// The rule's actual matcher count.
        count: usize,
        /// The cap that was exceeded ([`MAX_MATCHERS`]).
        max: usize,
    },
    /// A `contains`/`prefix`/`suffix` matcher's `value` was empty, which
    /// would make it match unconditionally against any non-empty line.
    #[error(
        "rule at index {rule_index} has a matcher on region `{region}` with an empty value \
         (contains/prefix/suffix with value=\"\" matches unconditionally)"
    )]
    TriviallySatisfiableMatcher {
        /// Index of the offending rule.
        rule_index: usize,
        /// The region the offending matcher is bound to.
        region: Region,
    },
}

#[cfg(test)]
mod tests {
    use super::{DetectionManifest, ManifestError, Matcher, Region, Rule};
    use crate::manifests::snapshot::AgentState;

    const MINIMAL: &str = r#"
agent_id = "test-agent"

[[rules]]
priority = 10
state = "idle"

[[rules.matchers]]
kind = "contains"
region = "prompt_box_body"
value = "hello"
"#;

    // ---- Region ---------------------------------------------------------

    #[test]
    fn region_as_str_matches_expected_tokens() {
        assert_eq!(Region::OscTitle.as_str(), "osc_title");
        assert_eq!(Region::PromptBoxBody.as_str(), "prompt_box_body");
        assert_eq!(Region::BottomNonEmptyLines.as_str(), "bottom_non_empty_lines");
        assert_eq!(Region::SpinnerText.as_str(), "spinner_text");
    }

    #[test]
    fn region_display_matches_as_str() {
        assert_eq!(format!("{}", Region::SpinnerText), "spinner_text");
    }

    #[test]
    fn region_all_has_four_distinct_variants() {
        let mut seen = std::collections::HashSet::new();
        for region in Region::ALL {
            assert!(seen.insert(region));
        }
        assert_eq!(seen.len(), 4);
    }

    #[test]
    fn region_toml_roundtrips_every_variant() {
        #[derive(serde::Deserialize)]
        struct Wrapper {
            region: Region,
        }
        for region in Region::ALL {
            let toml_value = format!("region = \"{}\"\n", region.as_str());
            let parsed: Wrapper = toml::from_str(&toml_value).expect("parses");
            assert_eq!(parsed.region, region);
        }
    }

    // ---- Matcher ----------------------------------------------------------

    #[test]
    fn matcher_equals_region_and_value_accessors() {
        let m = Matcher::Equals {
            region: Region::OscTitle,
            value: "x".to_string(),
        };
        assert_eq!(m.region(), Region::OscTitle);
        assert_eq!(m.value(), "x");
    }

    #[test]
    fn matcher_contains_region_and_value_accessors() {
        let m = Matcher::Contains {
            region: Region::PromptBoxBody,
            value: "y".to_string(),
        };
        assert_eq!(m.region(), Region::PromptBoxBody);
        assert_eq!(m.value(), "y");
    }

    #[test]
    fn matcher_prefix_region_and_value_accessors() {
        let m = Matcher::Prefix {
            region: Region::BottomNonEmptyLines,
            value: "z".to_string(),
        };
        assert_eq!(m.region(), Region::BottomNonEmptyLines);
        assert_eq!(m.value(), "z");
    }

    #[test]
    fn matcher_suffix_region_and_value_accessors() {
        let m = Matcher::Suffix {
            region: Region::SpinnerText,
            value: "w".to_string(),
        };
        assert_eq!(m.region(), Region::SpinnerText);
        assert_eq!(m.value(), "w");
    }

    #[test]
    fn matcher_toml_roundtrip_equals() {
        let toml_text = "kind = \"equals\"\nregion = \"osc_title\"\nvalue = \"abc\"\n";
        let m: Matcher = toml::from_str(toml_text).expect("parses");
        assert_eq!(
            m,
            Matcher::Equals {
                region: Region::OscTitle,
                value: "abc".to_string()
            }
        );
    }

    #[test]
    fn matcher_toml_roundtrip_contains() {
        let toml_text = "kind = \"contains\"\nregion = \"spinner_text\"\nvalue = \"abc\"\n";
        let m: Matcher = toml::from_str(toml_text).expect("parses");
        assert_eq!(
            m,
            Matcher::Contains {
                region: Region::SpinnerText,
                value: "abc".to_string()
            }
        );
    }

    #[test]
    fn matcher_toml_roundtrip_prefix() {
        let toml_text = "kind = \"prefix\"\nregion = \"prompt_box_body\"\nvalue = \"abc\"\n";
        let m: Matcher = toml::from_str(toml_text).expect("parses");
        assert_eq!(
            m,
            Matcher::Prefix {
                region: Region::PromptBoxBody,
                value: "abc".to_string()
            }
        );
    }

    #[test]
    fn matcher_toml_roundtrip_suffix() {
        let toml_text = "kind = \"suffix\"\nregion = \"bottom_non_empty_lines\"\nvalue = \"abc\"\n";
        let m: Matcher = toml::from_str(toml_text).expect("parses");
        assert_eq!(
            m,
            Matcher::Suffix {
                region: Region::BottomNonEmptyLines,
                value: "abc".to_string()
            }
        );
    }

    #[test]
    fn matcher_rejects_unknown_kind() {
        let toml_text = "kind = \"regex\"\nregion = \"osc_title\"\nvalue = \"abc\"\n";
        let result: Result<Matcher, _> = toml::from_str(toml_text);
        assert!(result.is_err(), "no regex-like matcher kind may exist (G6/house law)");
    }

    // ---- DetectionManifest::parse ------------------------------------------

    #[test]
    fn parses_a_minimal_valid_manifest() {
        let manifest = DetectionManifest::parse(MINIMAL).expect("valid");
        assert_eq!(manifest.agent_id, "test-agent");
        assert_eq!(manifest.rules.len(), 1);
    }

    #[test]
    fn parsed_rule_carries_expected_priority_and_state() {
        let manifest = DetectionManifest::parse(MINIMAL).expect("valid");
        assert_eq!(manifest.rules[0].priority, 10);
        assert_eq!(manifest.rules[0].state, AgentState::Idle);
    }

    #[test]
    fn parsed_rule_carries_expected_matcher() {
        let manifest = DetectionManifest::parse(MINIMAL).expect("valid");
        assert_eq!(manifest.rules[0].matchers.len(), 1);
        assert_eq!(manifest.rules[0].matchers[0].region(), Region::PromptBoxBody);
        assert_eq!(manifest.rules[0].matchers[0].value(), "hello");
    }

    #[test]
    fn rejects_malformed_toml_syntax() {
        let err = DetectionManifest::parse("this is not [ valid toml").expect_err("must fail");
        assert!(matches!(err, ManifestError::Toml(_)));
    }

    #[test]
    fn rejects_missing_agent_id_field() {
        let toml_text = r#"
[[rules]]
priority = 1
state = "idle"

[[rules.matchers]]
kind = "contains"
region = "osc_title"
value = "x"
"#;
        let err = DetectionManifest::parse(toml_text).expect_err("must fail");
        assert!(matches!(err, ManifestError::Toml(_)));
    }

    #[test]
    fn rejects_empty_agent_id() {
        let toml_text = r#"
agent_id = ""

[[rules]]
priority = 1
state = "idle"

[[rules.matchers]]
kind = "contains"
region = "osc_title"
value = "x"
"#;
        let err = DetectionManifest::parse(toml_text).expect_err("must fail");
        assert_eq!(err, ManifestError::EmptyAgentId);
    }

    #[test]
    fn rejects_whitespace_only_agent_id() {
        let toml_text = r#"
agent_id = "   "

[[rules]]
priority = 1
state = "idle"

[[rules.matchers]]
kind = "contains"
region = "osc_title"
value = "x"
"#;
        let err = DetectionManifest::parse(toml_text).expect_err("must fail");
        assert_eq!(err, ManifestError::EmptyAgentId);
    }

    #[test]
    fn rejects_empty_rules_list() {
        let toml_text = "agent_id = \"a\"\nrules = []\n";
        let err = DetectionManifest::parse(toml_text).expect_err("must fail");
        assert_eq!(err, ManifestError::EmptyRules);
    }

    #[test]
    fn rejects_rule_with_zero_matchers() {
        let toml_text = r#"
agent_id = "a"

[[rules]]
priority = 1
state = "idle"
matchers = []
"#;
        let err = DetectionManifest::parse(toml_text).expect_err("must fail");
        assert_eq!(err, ManifestError::EmptyMatchers { index: 0 });
    }

    #[test]
    fn rejects_trivially_satisfiable_contains_matcher() {
        let toml_text = r#"
agent_id = "a"

[[rules]]
priority = 1
state = "idle"

[[rules.matchers]]
kind = "contains"
region = "osc_title"
value = ""
"#;
        let err = DetectionManifest::parse(toml_text).expect_err("must fail");
        assert_eq!(
            err,
            ManifestError::TriviallySatisfiableMatcher {
                rule_index: 0,
                region: Region::OscTitle,
            }
        );
    }

    #[test]
    fn rejects_trivially_satisfiable_prefix_matcher() {
        let toml_text = r#"
agent_id = "a"

[[rules]]
priority = 1
state = "idle"

[[rules.matchers]]
kind = "prefix"
region = "prompt_box_body"
value = ""
"#;
        let err = DetectionManifest::parse(toml_text).expect_err("must fail");
        assert!(matches!(err, ManifestError::TriviallySatisfiableMatcher { .. }));
    }

    #[test]
    fn rejects_trivially_satisfiable_suffix_matcher() {
        let toml_text = r#"
agent_id = "a"

[[rules]]
priority = 1
state = "idle"

[[rules.matchers]]
kind = "suffix"
region = "prompt_box_body"
value = ""
"#;
        let err = DetectionManifest::parse(toml_text).expect_err("must fail");
        assert!(matches!(err, ManifestError::TriviallySatisfiableMatcher { .. }));
    }

    #[test]
    fn allows_empty_value_equals_matcher() {
        // Equals asserting the line is literally empty is a meaningful,
        // non-degenerate condition -- must NOT be rejected.
        let toml_text = r#"
agent_id = "a"

[[rules]]
priority = 1
state = "idle"

[[rules.matchers]]
kind = "equals"
region = "spinner_text"
value = ""
"#;
        let manifest = DetectionManifest::parse(toml_text).expect("must succeed");
        assert_eq!(manifest.rules[0].matchers[0].value(), "");
    }

    #[test]
    fn rejects_second_rule_with_zero_matchers_reports_correct_index() {
        let toml_text = r#"
agent_id = "a"

[[rules]]
priority = 1
state = "idle"

[[rules.matchers]]
kind = "contains"
region = "osc_title"
value = "x"

[[rules]]
priority = 2
state = "done"
matchers = []
"#;
        let err = DetectionManifest::parse(toml_text).expect_err("must fail");
        assert_eq!(err, ManifestError::EmptyMatchers { index: 1 });
    }

    #[test]
    fn manifest_error_display_names_offending_toml() {
        let err = DetectionManifest::parse("[[[broken").expect_err("must fail");
        assert!(err.to_string().starts_with("failed to parse manifest TOML:"));
    }

    #[test]
    fn manifest_supports_multiple_rules_and_multiple_matchers() {
        let toml_text = r#"
agent_id = "multi"

[[rules]]
priority = 100
state = "blocked"

[[rules.matchers]]
kind = "contains"
region = "bottom_non_empty_lines"
value = "Allow"

[[rules.matchers]]
kind = "suffix"
region = "bottom_non_empty_lines"
value = "?"

[[rules]]
priority = 10
state = "idle"

[[rules.matchers]]
kind = "prefix"
region = "prompt_box_body"
value = ">"
"#;
        let manifest = DetectionManifest::parse(toml_text).expect("valid");
        assert_eq!(manifest.rules.len(), 2);
        assert_eq!(manifest.rules[0].matchers.len(), 2);
        assert_eq!(manifest.rules[1].matchers.len(), 1);
    }

    #[test]
    fn manifest_json_schema_declares_agent_id_and_rules() {
        let schema = schemars::schema_for!(DetectionManifest);
        let value = schema.as_value();
        let properties = value
            .get("properties")
            .and_then(serde_json::Value::as_object)
            .expect("schema must declare properties");
        assert!(properties.contains_key("agent_id"));
        assert!(properties.contains_key("rules"));
    }

    #[test]
    fn rule_json_schema_declares_priority_state_matchers() {
        let schema = schemars::schema_for!(Rule);
        let value = schema.as_value();
        let properties = value
            .get("properties")
            .and_then(serde_json::Value::as_object)
            .expect("schema must declare properties");
        for key in ["priority", "state", "matchers"] {
            assert!(properties.contains_key(key), "schema missing `{key}`");
        }
    }

    #[test]
    fn manifest_clone_and_partial_eq_are_consistent() {
        let a = DetectionManifest::parse(MINIMAL).expect("valid");
        let b = a.clone();
        assert_eq!(a, b);
    }

    // ---- bounded-parsing security regressions (cross-family SHO P3) -------

    #[test]
    fn rejects_an_oversized_manifest_before_ever_invoking_the_toml_parser() {
        // Deliberately not even valid TOML -- proves the byte-length cap is
        // checked BEFORE `toml::from_str` runs, so an oversized hostile
        // manifest cannot force parser/memory amplification work.
        let oversized = "x".repeat(super::MAX_MANIFEST_BYTES + 1);
        let err = DetectionManifest::parse(&oversized).expect_err("must fail");
        assert!(matches!(err, ManifestError::TooLarge { .. }));
    }

    #[test]
    fn accepts_a_manifest_right_at_the_byte_cap_boundary_shape() {
        // A manifest exactly at the byte cap must not be rejected by the
        // size check itself (it may still fail TOML parsing, but never with
        // `TooLarge`) -- proves the cap is `> MAX`, not `>= MAX`.
        let mut padded = MINIMAL.to_string();
        while padded.len() < super::MAX_MANIFEST_BYTES {
            padded.push(' ');
        }
        padded.truncate(super::MAX_MANIFEST_BYTES);
        let err = DetectionManifest::parse(&padded);
        assert!(
            !matches!(err, Err(ManifestError::TooLarge { .. })),
            "a manifest exactly at the byte cap must not be refused as too-large"
        );
    }

    #[test]
    fn rejects_a_manifest_declaring_more_than_the_rule_cap() {
        let mut toml_text = String::from("agent_id = \"a\"\n");
        for _ in 0..=super::MAX_RULES {
            toml_text.push_str(
                "\n[[rules]]\npriority = 1\nstate = \"idle\"\n\n\
                 [[rules.matchers]]\nkind = \"contains\"\nregion = \"osc_title\"\nvalue = \"x\"\n",
            );
        }
        let err = DetectionManifest::parse(&toml_text).expect_err("must fail");
        assert!(matches!(err, ManifestError::TooManyRules { .. }));
    }

    #[test]
    fn rejects_a_rule_declaring_more_than_the_matcher_cap() {
        let mut toml_text = String::from("agent_id = \"a\"\n\n[[rules]]\npriority = 1\nstate = \"idle\"\n");
        for _ in 0..=super::MAX_MATCHERS {
            toml_text.push_str("\n[[rules.matchers]]\nkind = \"contains\"\nregion = \"osc_title\"\nvalue = \"x\"\n");
        }
        let err = DetectionManifest::parse(&toml_text).expect_err("must fail");
        assert!(matches!(err, ManifestError::TooManyMatchers { rule_index: 0, .. }));
    }

    #[test]
    fn too_large_error_message_includes_both_the_size_and_the_cap() {
        let err = ManifestError::TooLarge { bytes: 999, max: 100 };
        let message = err.to_string();
        assert!(message.contains("999"));
        assert!(message.contains("100"));
    }

    #[test]
    fn too_many_rules_error_message_includes_both_the_count_and_the_cap() {
        let err = ManifestError::TooManyRules { count: 999, max: 100 };
        let message = err.to_string();
        assert!(message.contains("999"));
        assert!(message.contains("100"));
    }

    #[test]
    fn too_many_matchers_error_message_includes_the_rule_index_count_and_cap() {
        let err = ManifestError::TooManyMatchers {
            rule_index: 3,
            count: 999,
            max: 100,
        };
        let message = err.to_string();
        assert!(message.contains('3'));
        assert!(message.contains("999"));
        assert!(message.contains("100"));
    }
}
