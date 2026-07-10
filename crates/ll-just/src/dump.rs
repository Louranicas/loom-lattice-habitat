//! Parses `just --dump --dump-format json` output into typed, in-memory
//! structures — the recipe-discovery half of T5.1
//! (`P5_OPS_SUBSTRATES_SCHEMATICS_LL20260707.md` §2). Pure: no IO, no
//! process spawning. Callers supply the JSON text; the vendored R-7 fixture
//! (`tests/fixtures/outer-justfile-dump.json`) was captured once, offline,
//! by running `just --dump --dump-format json` from the outer workspace
//! root — hermetic tests in this crate never shell out to the `just`
//! binary themselves (law 6).

use std::collections::BTreeMap;

use serde_json::Value;

use crate::error::JustError;

/// One segment of a recipe body line: either literal shell text the recipe
/// author wrote, or an interpolation `just --dump` renders as a
/// `[kind, expr]` pair (`{{variable}}` references and `just` function
/// calls such as `justfile_directory()`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BodySegment {
    /// Literal shell text, verbatim.
    Literal(String),
    /// An interpolation: `kind` is `just --dump`'s own tag (`"variable"` or
    /// `"call"` in every dump this crate has observed), `expr` is the
    /// referenced name/expression.
    Interpolation {
        /// The interpolation kind `just --dump` reports.
        kind: String,
        /// The referenced expression (a parameter name, a function-call
        /// name).
        expr: String,
    },
}

impl BodySegment {
    /// Returns the segment's literal text if it is [`Self::Literal`],
    /// `None` for an [`Self::Interpolation`].
    #[must_use]
    pub fn as_literal(&self) -> Option<&str> {
        match self {
            Self::Literal(text) => Some(text.as_str()),
            Self::Interpolation { .. } => None,
        }
    }
}

/// One line of a recipe's body: an ordered sequence of segments.
pub type BodyLine = Vec<BodySegment>;

/// One `just --dump` recipe parameter (`{{name}}`, with an optional
/// default).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParameterDump {
    /// The parameter's name.
    pub name: String,
    /// The parameter's literal default value, if `just --dump` reported
    /// one as a plain string (a computed/expression default is recorded as
    /// `None` — this crate does not evaluate `just` expressions).
    pub default: Option<String>,
}

/// One recipe as reported by `just --dump --dump-format json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecipeDump {
    /// The recipe's name (e.g. `"factory-arm-check"`).
    pub name: String,
    /// The recipe's `#` doc comment, if any.
    pub doc: Option<String>,
    /// `true` if the recipe's name starts with `_` (a `just` convention for
    /// "not meant to be invoked directly"; `just --dump` reports this
    /// explicitly rather than requiring name inspection).
    pub private: bool,
    /// The recipe's declared parameters, in signature order.
    pub parameters: Vec<ParameterDump>,
    /// Recipe names this recipe depends on (`just`'s own `recipe: dep1 dep2`
    /// syntax) — always resolved against the *same* justfile by `just`
    /// itself, unlike an inline `just <name>` call inside a recipe's body.
    pub dependencies: Vec<String>,
    /// The recipe's body, one entry per source line, each line an ordered
    /// sequence of [`BodySegment`]s.
    pub body: Vec<BodyLine>,
}

impl RecipeDump {
    /// Returns the literal (non-interpolated) text of each body line,
    /// joined per line — the text a keyword/pattern scan should read,
    /// since a `{{variable}}`'s *runtime value* is never something this
    /// crate can prove anything about statically.
    #[must_use]
    pub fn literal_lines(&self) -> Vec<String> {
        self.body
            .iter()
            .map(|line| {
                line.iter()
                    .filter_map(BodySegment::as_literal)
                    .collect::<Vec<_>>()
                    .join("")
            })
            .collect()
    }

    /// Returns `true` if any body line contains at least one
    /// [`BodySegment::Interpolation`] (a `{{variable}}` or `just`
    /// function-call reference).
    #[must_use]
    pub fn is_parameterized_body(&self) -> bool {
        self.body
            .iter()
            .any(|line| line.iter().any(|seg| matches!(seg, BodySegment::Interpolation { .. })))
    }
}

/// The largest raw `just --dump --dump-format json` text
/// [`JustDump::parse`] will even attempt to hand to the JSON parser, in
/// bytes.
///
/// P3-ratified "cap sizes" law: without this cap, an oversized/hostile dump
/// could force arbitrary parser/memory amplification work before any of
/// this module's own shape validation ever runs. The real vendored R-7
/// fixture (149 recipes, the outer habitat justfile's full front door) is
/// ~89 KiB; `4_194_304` (4 MiB) leaves roughly 47x headroom for legitimate
/// corpus growth while keeping the parser's worst-case input size
/// attacker-bounded, not attacker-sized. Larger than the 256 KiB manifest/
/// runbook/pins caps elsewhere in this workspace because a `just --dump`
/// document embeds every recipe's full body text (not a small fixed-shape
/// config), so its natural size scales with the corpus it describes.
pub const MAX_DUMP_JSON_BYTES: usize = 4_194_304;

/// A parsed `just --dump --dump-format json` document: every recipe plus
/// the justfile's own source path (P5-2 cwd-explicit provenance).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JustDump {
    /// The absolute path of the justfile this dump was captured from, if
    /// `just --dump` reported one (it does, in every dump this crate has
    /// observed, but the field is optional to stay robust to a
    /// future/older `just` that omits it).
    pub source: Option<String>,
    /// Every recipe in the dump, keyed by name, in a deterministic
    /// (alphabetical) order.
    recipes: BTreeMap<String, RecipeDump>,
}

impl JustDump {
    /// Parses `just --dump --dump-format json` output.
    ///
    /// # Errors
    ///
    /// Returns [`JustError::TooLarge`] if `json` exceeds
    /// [`MAX_DUMP_JSON_BYTES`] (checked BEFORE the JSON parser ever runs, so
    /// an oversized/hostile dump cannot force parser/memory amplification
    /// work), [`JustError::InvalidJson`] if `json` is not well-formed JSON,
    /// [`JustError::MissingField`] if the top-level `recipes` key is
    /// absent, or [`JustError::UnexpectedShape`] if `recipes` (or an entry
    /// within it) is not shaped like a `just --dump` document this crate
    /// recognizes.
    pub fn parse(json: &str) -> Result<Self, JustError> {
        if json.len() > MAX_DUMP_JSON_BYTES {
            return Err(JustError::TooLarge {
                bytes: json.len(),
                max: MAX_DUMP_JSON_BYTES,
            });
        }
        let value: Value = serde_json::from_str(json).map_err(|e| JustError::InvalidJson(e.to_string()))?;
        let root = value
            .as_object()
            .ok_or_else(|| JustError::UnexpectedShape("top-level value is not a JSON object".to_string()))?;
        let source = root.get("source").and_then(Value::as_str).map(str::to_string);
        let recipes_value = root.get("recipes").ok_or(JustError::MissingField("recipes"))?;
        let recipes_obj = recipes_value
            .as_object()
            .ok_or_else(|| JustError::UnexpectedShape("'recipes' is not a JSON object".to_string()))?;
        let mut recipes = BTreeMap::new();
        for (name, recipe_value) in recipes_obj {
            let recipe = parse_recipe(name, recipe_value)?;
            recipes.insert(name.clone(), recipe);
        }
        Ok(Self { source, recipes })
    }

    /// Looks up a recipe by name.
    #[must_use]
    pub fn recipe(&self, name: &str) -> Option<&RecipeDump> {
        self.recipes.get(name)
    }

    /// Returns every recipe name in the dump, in deterministic
    /// (alphabetical) order.
    pub fn recipe_names(&self) -> impl Iterator<Item = &str> {
        self.recipes.keys().map(String::as_str)
    }

    /// Returns the number of recipes in the dump.
    #[must_use]
    pub fn recipe_count(&self) -> usize {
        self.recipes.len()
    }

    /// Returns `true` if the dump has no recipes at all.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.recipes.is_empty()
    }
}

fn parse_recipe(name: &str, value: &Value) -> Result<RecipeDump, JustError> {
    let obj = value
        .as_object()
        .ok_or_else(|| JustError::UnexpectedShape(format!("recipe '{name}' is not a JSON object")))?;
    let doc = obj.get("doc").and_then(Value::as_str).map(str::to_string);
    let private = obj.get("private").and_then(Value::as_bool).unwrap_or(false);
    let parameters = obj
        .get("parameters")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(parse_parameter).collect())
        .unwrap_or_default();
    let dependencies = obj
        .get("dependencies")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(parse_dependency_name).collect())
        .unwrap_or_default();
    let body = obj
        .get("body")
        .and_then(Value::as_array)
        .map(|lines| lines.iter().map(parse_body_line).collect())
        .unwrap_or_default();
    Ok(RecipeDump {
        name: name.to_string(),
        doc,
        private,
        parameters,
        dependencies,
        body,
    })
}

fn parse_parameter(value: &Value) -> Option<ParameterDump> {
    let obj = value.as_object()?;
    let name = obj.get("name")?.as_str()?.to_string();
    let default = obj.get("default").and_then(Value::as_str).map(str::to_string);
    Some(ParameterDump { name, default })
}

fn parse_dependency_name(value: &Value) -> Option<String> {
    value.as_object()?.get("recipe")?.as_str().map(str::to_string)
}

fn parse_body_line(value: &Value) -> BodyLine {
    let Some(segments) = value.as_array() else {
        return Vec::new();
    };
    segments.iter().map(parse_body_segment).collect()
}

fn parse_body_segment(value: &Value) -> BodySegment {
    if let Some(text) = value.as_str() {
        return BodySegment::Literal(text.to_string());
    }
    if let Some(arr) = value.as_array() {
        if let [kind, expr] = arr.as_slice() {
            if let (Some(kind), Some(expr)) = (kind.as_str(), expr.as_str()) {
                return BodySegment::Interpolation {
                    kind: kind.to_string(),
                    expr: expr.to_string(),
                };
            }
        }
    }
    // An unrecognized segment shape: preserve it as opaque literal text
    // rather than silently dropping it. Fail-closed for the classifier's
    // benefit (over-counting as literal text can only make a keyword scan
    // MORE likely to flag risk, never less), and forward-compatible with a
    // future `just --dump` format this crate hasn't seen yet.
    BodySegment::Literal(value.to_string())
}

#[cfg(test)]
mod tests {
    use super::{BodySegment, JustDump, MAX_DUMP_JSON_BYTES};
    use crate::error::JustError;

    fn minimal_dump_json() -> &'static str {
        r#"{
            "source": "/tmp/justfile",
            "recipes": {
                "gate": {
                    "name": "gate",
                    "doc": "4-stage quality gate",
                    "private": false,
                    "parameters": [{"name": "svc", "default": "."}],
                    "dependencies": [],
                    "body": [["cargo check"], ["cargo test"]]
                }
            }
        }"#
    }

    #[test]
    fn parse_succeeds_on_minimal_document() {
        let dump = JustDump::parse(minimal_dump_json()).expect("valid dump");
        assert_eq!(dump.recipe_count(), 1);
    }

    #[test]
    fn parse_captures_source_path() {
        let dump = JustDump::parse(minimal_dump_json()).expect("valid dump");
        assert_eq!(dump.source.as_deref(), Some("/tmp/justfile"));
    }

    #[test]
    fn parse_rejects_malformed_json() {
        let err = JustDump::parse("{not valid json").expect_err("must fail");
        assert!(matches!(err, JustError::InvalidJson(_)));
    }

    #[test]
    fn parse_rejects_a_document_exceeding_the_byte_cap_before_the_json_parser_ever_runs() {
        // P3-ratified "cap sizes" law: deliberately malformed JSON padding
        // (`{` repeated) past MAX_DUMP_JSON_BYTES -- if the cap were not
        // checked first, this would surface as `InvalidJson`, not
        // `TooLarge`.
        let oversized = "{".repeat(MAX_DUMP_JSON_BYTES + 1);
        let err = JustDump::parse(&oversized).expect_err("must fail");
        match err {
            JustError::TooLarge { bytes, max } => {
                assert_eq!(max, MAX_DUMP_JSON_BYTES);
                assert!(bytes > max);
            }
            other => panic!("expected JustError::TooLarge, got {other:?}"),
        }
    }

    #[test]
    fn parse_accepts_a_document_exactly_at_the_byte_cap_shape_permitting() {
        // Proves the cap is `>`, not `>=`: padding a well-formed, minimal
        // document out to exactly MAX_DUMP_JSON_BYTES (via JSON whitespace,
        // which the parser ignores) must not be refused as too-large.
        let mut json = r#"{"recipes": {}"#.to_string();
        while json.len() + 1 < MAX_DUMP_JSON_BYTES {
            json.push(' ');
        }
        json.push('}');
        assert_eq!(json.len(), MAX_DUMP_JSON_BYTES);
        let result = JustDump::parse(&json);
        assert!(!matches!(result, Err(JustError::TooLarge { .. })), "a document exactly at the cap must not be refused as too-large: {result:?}");
    }

    #[test]
    fn parse_rejects_top_level_array() {
        let err = JustDump::parse("[]").expect_err("must fail");
        assert!(matches!(err, JustError::UnexpectedShape(_)));
    }

    #[test]
    fn parse_rejects_missing_recipes_field() {
        let err = JustDump::parse(r#"{"source": "/tmp/justfile"}"#).expect_err("must fail");
        assert_eq!(err, JustError::MissingField("recipes"));
    }

    #[test]
    fn parse_rejects_recipes_not_an_object() {
        let err = JustDump::parse(r#"{"recipes": []}"#).expect_err("must fail");
        assert!(matches!(err, JustError::UnexpectedShape(_)));
    }

    #[test]
    fn parse_rejects_recipe_entry_not_an_object() {
        let err = JustDump::parse(r#"{"recipes": {"gate": "not-an-object"}}"#).expect_err("must fail");
        assert!(matches!(err, JustError::UnexpectedShape(_)));
    }

    #[test]
    fn parse_tolerates_missing_optional_fields() {
        let json = r#"{"recipes": {"bare": {"name": "bare"}}}"#;
        let dump = JustDump::parse(json).expect("valid dump");
        let recipe = dump.recipe("bare").expect("recipe present");
        assert_eq!(recipe.doc, None);
        assert!(!recipe.private);
        assert!(recipe.parameters.is_empty());
        assert!(recipe.dependencies.is_empty());
        assert!(recipe.body.is_empty());
    }

    #[test]
    fn parse_tolerates_missing_source() {
        let json = r#"{"recipes": {}}"#;
        let dump = JustDump::parse(json).expect("valid dump");
        assert_eq!(dump.source, None);
    }

    #[test]
    fn recipe_looks_up_by_name() {
        let dump = JustDump::parse(minimal_dump_json()).expect("valid dump");
        assert!(dump.recipe("gate").is_some());
        assert!(dump.recipe("does-not-exist").is_none());
    }

    #[test]
    fn recipe_names_lists_every_recipe() {
        let dump = JustDump::parse(minimal_dump_json()).expect("valid dump");
        let names: Vec<&str> = dump.recipe_names().collect();
        assert_eq!(names, vec!["gate"]);
    }

    #[test]
    fn recipe_names_are_alphabetically_ordered() {
        let json = r#"{"recipes": {"zzz": {"name": "zzz"}, "aaa": {"name": "aaa"}, "mmm": {"name": "mmm"}}}"#;
        let dump = JustDump::parse(json).expect("valid dump");
        let names: Vec<&str> = dump.recipe_names().collect();
        assert_eq!(names, vec!["aaa", "mmm", "zzz"]);
    }

    #[test]
    fn recipe_count_matches_number_of_entries() {
        let json = r#"{"recipes": {"a": {"name": "a"}, "b": {"name": "b"}}}"#;
        let dump = JustDump::parse(json).expect("valid dump");
        assert_eq!(dump.recipe_count(), 2);
    }

    #[test]
    fn is_empty_true_for_no_recipes() {
        let dump = JustDump::parse(r#"{"recipes": {}}"#).expect("valid dump");
        assert!(dump.is_empty());
    }

    #[test]
    fn is_empty_false_when_recipes_present() {
        let dump = JustDump::parse(minimal_dump_json()).expect("valid dump");
        assert!(!dump.is_empty());
    }

    #[test]
    fn recipe_doc_is_captured() {
        let dump = JustDump::parse(minimal_dump_json()).expect("valid dump");
        let recipe = dump.recipe("gate").expect("present");
        assert_eq!(recipe.doc.as_deref(), Some("4-stage quality gate"));
    }

    #[test]
    fn recipe_doc_none_when_null() {
        let json = r#"{"recipes": {"a": {"name": "a", "doc": null}}}"#;
        let dump = JustDump::parse(json).expect("valid dump");
        assert_eq!(dump.recipe("a").expect("present").doc, None);
    }

    #[test]
    fn recipe_private_flag_parsed_true() {
        let json = r#"{"recipes": {"_hidden": {"name": "_hidden", "private": true}}}"#;
        let dump = JustDump::parse(json).expect("valid dump");
        assert!(dump.recipe("_hidden").expect("present").private);
    }

    #[test]
    fn recipe_private_defaults_false() {
        let json = r#"{"recipes": {"a": {"name": "a"}}}"#;
        let dump = JustDump::parse(json).expect("valid dump");
        assert!(!dump.recipe("a").expect("present").private);
    }

    #[test]
    fn recipe_parameters_captures_name_and_default() {
        let dump = JustDump::parse(minimal_dump_json()).expect("valid dump");
        let recipe = dump.recipe("gate").expect("present");
        assert_eq!(recipe.parameters.len(), 1);
        assert_eq!(recipe.parameters[0].name, "svc");
        assert_eq!(recipe.parameters[0].default.as_deref(), Some("."));
    }

    #[test]
    fn recipe_parameters_with_no_default_is_none() {
        let json = r#"{"recipes": {"a": {"name": "a", "parameters": [{"name": "x", "default": null}]}}}"#;
        let dump = JustDump::parse(json).expect("valid dump");
        assert_eq!(dump.recipe("a").expect("present").parameters[0].default, None);
    }

    #[test]
    fn recipe_dependencies_extracts_recipe_names_only() {
        let json = r#"{"recipes": {"a": {"name": "a", "dependencies": [
            {"recipe": "b", "arguments": []},
            {"recipe": "c", "arguments": [{"variable":"x"}]}
        ]}}}"#;
        let dump = JustDump::parse(json).expect("valid dump");
        assert_eq!(dump.recipe("a").expect("present").dependencies, vec!["b", "c"]);
    }

    #[test]
    fn recipe_dependencies_defaults_empty() {
        let json = r#"{"recipes": {"a": {"name": "a"}}}"#;
        let dump = JustDump::parse(json).expect("valid dump");
        assert!(dump.recipe("a").expect("present").dependencies.is_empty());
    }

    #[test]
    fn body_parses_literal_only_line() {
        let dump = JustDump::parse(minimal_dump_json()).expect("valid dump");
        let recipe = dump.recipe("gate").expect("present");
        assert_eq!(recipe.body[0], vec![BodySegment::Literal("cargo check".to_string())]);
    }

    #[test]
    fn body_parses_interpolation_segment() {
        let json = r#"{"recipes": {"a": {"name": "a", "body": [
            ["prefix ", ["variable", "svc"], " suffix"]
        ]}}}"#;
        let dump = JustDump::parse(json).expect("valid dump");
        let recipe = dump.recipe("a").expect("present");
        assert_eq!(
            recipe.body[0],
            vec![
                BodySegment::Literal("prefix ".to_string()),
                BodySegment::Interpolation {
                    kind: "variable".to_string(),
                    expr: "svc".to_string()
                },
                BodySegment::Literal(" suffix".to_string()),
            ]
        );
    }

    #[test]
    fn body_parses_call_interpolation_kind() {
        let json = r#"{"recipes": {"a": {"name": "a", "body": [
            [["call", "justfile_directory"]]
        ]}}}"#;
        let dump = JustDump::parse(json).expect("valid dump");
        let recipe = dump.recipe("a").expect("present");
        assert_eq!(
            recipe.body[0][0],
            BodySegment::Interpolation {
                kind: "call".to_string(),
                expr: "justfile_directory".to_string()
            }
        );
    }

    #[test]
    fn body_unexpected_segment_shape_preserved_as_literal() {
        let json = r#"{"recipes": {"a": {"name": "a", "body": [
            [42]
        ]}}}"#;
        let dump = JustDump::parse(json).expect("valid dump");
        let recipe = dump.recipe("a").expect("present");
        assert!(matches!(recipe.body[0][0], BodySegment::Literal(_)));
    }

    #[test]
    fn body_line_that_is_not_an_array_becomes_empty() {
        let json = r#"{"recipes": {"a": {"name": "a", "body": ["not-an-array"]}}}"#;
        let dump = JustDump::parse(json).expect("valid dump");
        assert_eq!(dump.recipe("a").expect("present").body, vec![Vec::new()]);
    }

    #[test]
    fn literal_lines_concatenates_literal_segments_per_line() {
        let dump = JustDump::parse(minimal_dump_json()).expect("valid dump");
        let recipe = dump.recipe("gate").expect("present");
        assert_eq!(recipe.literal_lines(), vec!["cargo check".to_string(), "cargo test".to_string()]);
    }

    #[test]
    fn literal_lines_drops_interpolation_content() {
        let json = r#"{"recipes": {"a": {"name": "a", "body": [
            ["run ", ["variable", "secret"], " now"]
        ]}}}"#;
        let dump = JustDump::parse(json).expect("valid dump");
        let recipe = dump.recipe("a").expect("present");
        assert_eq!(recipe.literal_lines(), vec!["run  now".to_string()]);
    }

    #[test]
    fn literal_lines_empty_for_recipe_with_no_body() {
        let json = r#"{"recipes": {"a": {"name": "a"}}}"#;
        let dump = JustDump::parse(json).expect("valid dump");
        assert!(dump.recipe("a").expect("present").literal_lines().is_empty());
    }

    #[test]
    fn is_parameterized_body_true_when_interpolation_present() {
        let json = r#"{"recipes": {"a": {"name": "a", "body": [
            ["x ", ["variable", "y"]]
        ]}}}"#;
        let dump = JustDump::parse(json).expect("valid dump");
        assert!(dump.recipe("a").expect("present").is_parameterized_body());
    }

    #[test]
    fn is_parameterized_body_false_for_pure_literal_body() {
        let dump = JustDump::parse(minimal_dump_json()).expect("valid dump");
        assert!(!dump.recipe("gate").expect("present").is_parameterized_body());
    }

    #[test]
    fn is_parameterized_body_false_for_empty_body() {
        let json = r#"{"recipes": {"a": {"name": "a"}}}"#;
        let dump = JustDump::parse(json).expect("valid dump");
        assert!(!dump.recipe("a").expect("present").is_parameterized_body());
    }

    #[test]
    fn as_literal_returns_none_for_interpolation() {
        let seg = BodySegment::Interpolation {
            kind: "variable".to_string(),
            expr: "x".to_string(),
        };
        assert_eq!(seg.as_literal(), None);
    }

    #[test]
    fn as_literal_returns_text_for_literal() {
        let seg = BodySegment::Literal("hello".to_string());
        assert_eq!(seg.as_literal(), Some("hello"));
    }

    #[test]
    fn parse_multiple_recipes_all_present() {
        let json = r#"{"recipes": {
            "a": {"name": "a", "doc": "doc a"},
            "b": {"name": "b", "doc": "doc b"}
        }}"#;
        let dump = JustDump::parse(json).expect("valid dump");
        assert_eq!(dump.recipe_count(), 2);
        assert_eq!(dump.recipe("a").expect("present").doc.as_deref(), Some("doc a"));
        assert_eq!(dump.recipe("b").expect("present").doc.as_deref(), Some("doc b"));
    }

    #[test]
    fn parse_rejects_top_level_string() {
        let err = JustDump::parse("\"just a string\"").expect_err("must fail");
        assert!(matches!(err, JustError::UnexpectedShape(_)));
    }

    #[test]
    fn parse_rejects_empty_input() {
        let err = JustDump::parse("").expect_err("must fail");
        assert!(matches!(err, JustError::InvalidJson(_)));
    }

    #[test]
    fn parse_tolerates_extra_unknown_top_level_fields() {
        let json = r#"{"recipes": {}, "aliases": {}, "groups": [], "settings": {"quiet": false}}"#;
        assert!(JustDump::parse(json).is_ok());
    }

    #[test]
    fn parse_dependency_entry_missing_recipe_field_is_skipped() {
        let json = r#"{"recipes": {"a": {"name": "a", "dependencies": [{"arguments": []}]}}}"#;
        let dump = JustDump::parse(json).expect("valid dump");
        assert!(dump.recipe("a").expect("present").dependencies.is_empty());
    }

    #[test]
    fn parse_parameter_entry_missing_name_is_skipped() {
        let json = r#"{"recipes": {"a": {"name": "a", "parameters": [{"default": "x"}]}}}"#;
        let dump = JustDump::parse(json).expect("valid dump");
        assert!(dump.recipe("a").expect("present").parameters.is_empty());
    }

    #[test]
    fn parse_real_vendored_fixture_yields_149_recipes() {
        let json = include_str!("../tests/fixtures/outer-justfile-dump.json");
        let dump = JustDump::parse(json).expect("vendored fixture parses");
        assert_eq!(dump.recipe_count(), 149);
    }

    #[test]
    fn parse_real_vendored_fixture_source_matches_outer_justfile() {
        let json = include_str!("../tests/fixtures/outer-justfile-dump.json");
        let dump = JustDump::parse(json).expect("vendored fixture parses");
        assert_eq!(dump.source.as_deref(), Some("/home/louranicas/claude-code-workspace/justfile"));
    }

    #[test]
    fn parse_real_vendored_fixture_contains_known_recipe() {
        let json = include_str!("../tests/fixtures/outer-justfile-dump.json");
        let dump = JustDump::parse(json).expect("vendored fixture parses");
        let recipe = dump.recipe("factory-arm-check").expect("known recipe present");
        assert_eq!(recipe.doc.as_deref(), Some("Verify a dev deploy arm grant; production grants fail closed."));
    }

    #[test]
    fn parse_real_vendored_fixture_gate_recipe_has_shebang_body() {
        let json = include_str!("../tests/fixtures/outer-justfile-dump.json");
        let dump = JustDump::parse(json).expect("vendored fixture parses");
        let recipe = dump.recipe("gate").expect("known recipe present");
        assert!(recipe.literal_lines()[0].contains("#!/usr/bin/env bash"));
    }

    #[test]
    fn parse_real_vendored_fixture_ship_declares_dependencies() {
        let json = include_str!("../tests/fixtures/outer-justfile-dump.json");
        let dump = JustDump::parse(json).expect("vendored fixture parses");
        let recipe = dump.recipe("ship").expect("known recipe present");
        assert_eq!(recipe.dependencies, vec!["law".to_string(), "gate".to_string()]);
    }
}
