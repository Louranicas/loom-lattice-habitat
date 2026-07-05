//! `ll-kdl-validate` — an offline, zero-network, zero-zellij-session KDL
//! syntax + structural validator for `LoomLattice` Habitat `layouts/*.kdl`
//! files (T1.5 scratch tool, `DESIGN_P1.md` §2 T1.5 row).
//!
//! This crate exists to satisfy the "KDL validated by parse" acceptance leg
//! of the T1.5 task brief without ever driving a zellij session (LL-GENESIS
//! BUILD LAW: no fiber drives a zellij session — spike substrate truth (a)/
//! (b) defer every live-session acceptance to one attended bring-up step).
//! It parses raw KDL text with the [`kdl`] crate and then walks the resulting
//! [`KdlDocument`] to check the specific structural shape a "gold-N" bay
//! layout is expected to have: a top-level `layout` node containing exactly
//! one `default_tab_template` and some number of `tab` nodes, each carrying
//! a `name` property, plus at least one `plugin location="..."` node
//! somewhere in the tree for each expected WASM artifact.
//!
//! Nothing here forks or reimplements zellij's own KDL *semantics* (split
//! direction resolution, size arithmetic, template substitution) — that
//! logic lives in `zellij-utils` and is exercised for real only at the
//! attended burn-in bring-up (`docs/runbooks/burn-in-bring-up.md`). This
//! crate only proves the file is syntactically valid KDL and carries the
//! specific top-level shape this repo's tooling expects.

#![forbid(unsafe_code)]

use std::fmt;

use kdl::{KdlDocument, KdlNode};

/// The name of the single top-level node every `LoomLattice` Habitat layout
/// file is expected to declare its content under (`"layout"`).
pub const LAYOUT_NODE_NAME: &str = "layout";

/// The node name zellij's KDL layout grammar reserves for a reusable,
/// per-tab skeleton applied to every bare `tab` node in the same document
/// (`"default_tab_template"` — verified against the vendored
/// `zellij-utils 0.43.1` parser's reserved-word list and its own
/// `layout_with_default_tab_template` fixture test).
pub const DEFAULT_TAB_TEMPLATE_NODE_NAME: &str = "default_tab_template";

/// The node name for one bay/tab entry (`"tab"`).
pub const TAB_NODE_NAME: &str = "tab";

/// The node name for a zellij plugin pane (`"plugin"`).
pub const PLUGIN_NODE_NAME: &str = "plugin";

/// The property key a `plugin` node carries its WASM/builtin URI under
/// (`"location"`).
pub const PLUGIN_LOCATION_KEY: &str = "location";

/// The property key a `tab` node carries its display name under (`"name"`).
pub const TAB_NAME_KEY: &str = "name";

/// An error encountered while parsing or structurally validating a
/// `LoomLattice` Habitat layout file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidateError {
    /// The raw text failed to parse as KDL at all. Carries the underlying
    /// parser's own rendered message (via `Display`, not `Debug`, so it
    /// stays human-readable without leaking internal `miette` span
    /// plumbing details this crate does not otherwise depend on).
    Parse(String),
    /// The document parsed as KDL but did not contain a top-level
    /// [`LAYOUT_NODE_NAME`] node.
    MissingLayoutNode,
}

impl fmt::Display for ValidateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ValidateError::Parse(reason) => write!(f, "failed to parse KDL: {reason}"),
            ValidateError::MissingLayoutNode => {
                write!(f, "document has no top-level '{LAYOUT_NODE_NAME}' node")
            }
        }
    }
}

impl std::error::Error for ValidateError {}

/// Parses `raw` as a [`KdlDocument`].
///
/// # Errors
///
/// Returns [`ValidateError::Parse`] if `raw` is not syntactically valid KDL.
pub fn parse_document(raw: &str) -> Result<KdlDocument, ValidateError> {
    raw.parse::<KdlDocument>()
        .map_err(|err| ValidateError::Parse(err.to_string()))
}

/// Returns the node's own name as a plain `&str` (unwrapping the `kdl` crate's
/// `KdlIdentifier` newtype, which itself never fails — an identifier is
/// always representable as its bare string value).
#[must_use]
pub fn node_name(node: &KdlNode) -> &str {
    node.name().value()
}

/// Finds the single top-level [`LAYOUT_NODE_NAME`] node in `doc`, if present.
/// If more than one exists (malformed input), the first one is returned —
/// callers that care about that specific defect should use
/// [`count_top_level_nodes_named`] separately.
#[must_use]
pub fn find_layout_node(doc: &KdlDocument) -> Option<&KdlNode> {
    doc.nodes().iter().find(|node| node_name(node) == LAYOUT_NODE_NAME)
}

/// Counts how many top-level nodes of `doc` are named `name`.
#[must_use]
pub fn count_top_level_nodes_named(doc: &KdlDocument, name: &str) -> usize {
    doc.nodes().iter().filter(|node| node_name(node) == name).count()
}

/// Returns every direct child of `node` named `child_name` (empty if `node`
/// has no children block at all, or none match).
#[must_use]
pub fn direct_children_named<'a>(node: &'a KdlNode, child_name: &str) -> Vec<&'a KdlNode> {
    node.children()
        .map(|doc| doc.nodes().iter().filter(|child| node_name(child) == child_name).collect())
        .unwrap_or_default()
}

/// Returns every top-level `tab` node directly under the `layout` node
/// (i.e. the bay list — this does NOT recurse into `default_tab_template`
/// or `pane` bodies, where a differently-scoped `tab` name could never
/// legally appear per the zellij grammar, but this function does not need to
/// assume that to be correct: it only ever looks at `layout_node`'s own
/// direct children).
#[must_use]
pub fn top_level_tabs(layout_node: &KdlNode) -> Vec<&KdlNode> {
    direct_children_named(layout_node, TAB_NODE_NAME)
}

/// Returns `true` if `layout_node` declares exactly one
/// [`DEFAULT_TAB_TEMPLATE_NODE_NAME`] child.
#[must_use]
pub fn has_default_tab_template(layout_node: &KdlNode) -> bool {
    direct_children_named(layout_node, DEFAULT_TAB_TEMPLATE_NODE_NAME).len() == 1
}

/// Reads a string-valued property named `key` off `node` (e.g.
/// `tab name="orchestrator"` → `node_string_property(tab_node, "name")`
/// → `Some("orchestrator")`). Returns `None` if the property is absent, or
/// present but not a string value (e.g. a bare number or boolean).
#[must_use]
pub fn node_string_property<'a>(node: &'a KdlNode, key: &str) -> Option<&'a str> {
    node.get(key).and_then(|entry| entry.value().as_string())
}

/// Returns the ordered list of `name="..."` values off every top-level `tab`
/// node under `layout_node`, in document order. A `tab` node with no `name`
/// property (or a non-string one) is skipped — callers that need to detect
/// that defect should compare `tab_names(..).len()` against
/// `top_level_tabs(..).len()`.
#[must_use]
pub fn tab_names(layout_node: &KdlNode) -> Vec<String> {
    top_level_tabs(layout_node)
        .into_iter()
        .filter_map(|tab| node_string_property(tab, TAB_NAME_KEY).map(str::to_owned))
        .collect()
}

/// Recursively collects every `plugin location="..."` string value anywhere
/// in `doc` (including inside `default_tab_template`, nested `pane` blocks,
/// at any depth) — the KDL-level equivalent of "which WASM/builtin URIs does
/// this layout reference".
#[must_use]
pub fn collect_plugin_locations(doc: &KdlDocument) -> Vec<String> {
    let mut out = Vec::new();
    collect_plugin_locations_into(doc, &mut out);
    out
}

fn collect_plugin_locations_into(doc: &KdlDocument, out: &mut Vec<String>) {
    for node in doc.nodes() {
        if node_name(node) == PLUGIN_NODE_NAME {
            if let Some(location) = node_string_property(node, PLUGIN_LOCATION_KEY) {
                out.push(location.to_owned());
            }
        }
        if let Some(children) = node.children() {
            collect_plugin_locations_into(children, out);
        }
    }
}

/// The structural facts this crate extracts from a "gold-N" style
/// `LoomLattice` Habitat layout file, independent of any particular expected
/// values — [`validate_gold_layout`] compares this against caller-supplied
/// expectations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoldLayoutReport {
    /// How many top-level `layout` nodes the document declared (should be
    /// exactly 1; [`find_layout_node`] silently picks the first if this is
    /// not 1, so callers that care about this defect read this field).
    pub layout_node_count: usize,
    /// How many top-level `tab` nodes exist directly under the `layout`
    /// node.
    pub tab_count: usize,
    /// The `name="..."` value of each top-level `tab` node, in document
    /// order (skipping any that lack a string `name` property — see
    /// [`tab_names`]).
    pub tab_names: Vec<String>,
    /// Whether the `layout` node declares exactly one
    /// `default_tab_template` child.
    pub has_template: bool,
    /// Every `plugin location="..."` string found anywhere in the document.
    pub plugin_locations: Vec<String>,
}

/// Parses `raw` and extracts a [`GoldLayoutReport`] describing its top-level
/// shape.
///
/// # Errors
///
/// Returns [`ValidateError::Parse`] if `raw` is not valid KDL, or
/// [`ValidateError::MissingLayoutNode`] if it parses but has no top-level
/// `layout` node.
pub fn validate_gold_layout(raw: &str) -> Result<GoldLayoutReport, ValidateError> {
    let doc = parse_document(raw)?;
    let layout_node_count = count_top_level_nodes_named(&doc, LAYOUT_NODE_NAME);
    let layout_node = find_layout_node(&doc).ok_or(ValidateError::MissingLayoutNode)?;
    Ok(GoldLayoutReport {
        layout_node_count,
        tab_count: top_level_tabs(layout_node).len(),
        tab_names: tab_names(layout_node),
        has_template: has_default_tab_template(layout_node),
        plugin_locations: collect_plugin_locations(&doc),
    })
}

/// Returns `true` if any entry in `haystack` contains `needle` as a
/// substring (the check [`validate_gold_layout`] callers use to confirm a
/// specific plugin artifact, e.g. `"glass-spine.wasm"`, is referenced
/// somewhere in the layout without requiring an exact full-path match).
#[must_use]
pub fn any_contains(haystack: &[String], needle: &str) -> bool {
    haystack.iter().any(|entry| entry.contains(needle))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::fmt::Write;

    use super::{
        any_contains, collect_plugin_locations, count_top_level_nodes_named, direct_children_named,
        find_layout_node, has_default_tab_template, node_name, node_string_property,
        parse_document, tab_names, top_level_tabs, validate_gold_layout, ValidateError,
        DEFAULT_TAB_TEMPLATE_NODE_NAME, LAYOUT_NODE_NAME, PLUGIN_NODE_NAME, TAB_NODE_NAME,
    };

    const MINIMAL_GOLD_FIXTURE: &str = r#"
layout {
    default_tab_template {
        pane split_direction="vertical" {
            pane size=24 name="side" {
                plugin location="file:/abs/path/lattice-navigator.wasm"
            }
            pane split_direction="vertical" {
                children
            }
            pane size=42 name="glass" {
                plugin location="file:/abs/path/glass-spine.wasm"
            }
        }
    }

    tab name="orchestrator" focus=true {
        pane size="50%" name="conductor"
        pane split_direction="horizontal" size="50%" {
            pane size="50%" name="monitor"
            pane size="50%" name="shell"
        }
    }

    tab name="watcher" {
        pane size="50%" name="warden"
        pane split_direction="horizontal" size="50%" {
            pane size="50%" name="monitor"
            pane size="50%" name="shell"
        }
    }
}
"#;

    #[test]
    fn parse_document_accepts_the_minimal_gold_fixture() {
        assert!(parse_document(MINIMAL_GOLD_FIXTURE).is_ok());
    }

    #[test]
    fn parse_document_rejects_unbalanced_braces() {
        let err = parse_document("layout { pane {").expect_err("must fail");
        assert!(matches!(err, ValidateError::Parse(_)));
    }

    #[test]
    fn parse_document_rejects_stray_closing_brace() {
        let err = parse_document("layout { } }").expect_err("must fail");
        assert!(matches!(err, ValidateError::Parse(_)));
    }

    #[test]
    fn parse_document_accepts_an_empty_document() {
        // KDL treats an empty (or whitespace-only) input as a valid, empty
        // document — this pins that intentional looseness rather than
        // assuming a `layout` node is mandatory at the raw-parse level (that
        // requirement is `validate_gold_layout`'s job, one layer up).
        assert!(parse_document("").is_ok());
        assert!(parse_document("   \n\t  ").is_ok());
    }

    #[test]
    fn parse_document_accepts_line_and_block_comments() {
        let raw = "// a comment\nlayout {\n  /* block */ tab name=\"x\" {}\n}\n";
        assert!(parse_document(raw).is_ok());
    }

    #[test]
    fn parse_document_accepts_raw_strings() {
        // Every sibling node must be newline- or semicolon-terminated (a
        // parent's own closing brace does NOT implicitly terminate the
        // preceding child on the kdl 4.7.1 parser this crate pins — verified
        // empirically against this exact parser, not assumed from the KDL
        // spec prose), so the raw-string node sits on its own line here.
        let raw = "layout {\n  tab name=r#\"has \"quotes\" inside\"# {}\n}\n";
        assert!(parse_document(raw).is_ok());
    }

    #[test]
    fn parse_document_error_message_is_human_readable_not_empty() {
        let err = parse_document("layout {{{").expect_err("must fail");
        assert!(!err.to_string().is_empty());
    }

    #[test]
    fn node_name_reads_plain_identifiers() {
        let doc = parse_document("hello 1 2 3").expect("valid");
        assert_eq!(node_name(&doc.nodes()[0]), "hello");
    }

    #[test]
    fn find_layout_node_locates_the_top_level_layout_node() {
        let doc = parse_document(MINIMAL_GOLD_FIXTURE).expect("valid");
        assert!(find_layout_node(&doc).is_some());
    }

    #[test]
    fn find_layout_node_returns_none_when_absent() {
        let doc = parse_document("something_else {\n  tab name=\"x\" {}\n}\n").expect("valid");
        assert!(find_layout_node(&doc).is_none());
    }

    #[test]
    fn find_layout_node_returns_the_first_of_several() {
        let raw = "layout {\n  tab name=\"a\" {}\n}\nlayout {\n  tab name=\"b\" {}\n}\n";
        let doc = parse_document(raw).expect("valid");
        let layout = find_layout_node(&doc).expect("present");
        assert_eq!(tab_names(layout), vec!["a".to_owned()]);
    }

    #[test]
    fn count_top_level_nodes_named_counts_layout_nodes() {
        let doc = parse_document(MINIMAL_GOLD_FIXTURE).expect("valid");
        assert_eq!(count_top_level_nodes_named(&doc, LAYOUT_NODE_NAME), 1);
    }

    #[test]
    fn count_top_level_nodes_named_detects_a_duplicate_layout_node() {
        let raw = "layout {\n  tab name=\"a\" {}\n}\nlayout {\n  tab name=\"b\" {}\n}\n";
        let doc = parse_document(raw).expect("valid");
        assert_eq!(count_top_level_nodes_named(&doc, LAYOUT_NODE_NAME), 2);
    }

    #[test]
    fn count_top_level_nodes_named_is_zero_for_an_absent_name() {
        let doc = parse_document("layout {}").expect("valid");
        assert_eq!(count_top_level_nodes_named(&doc, "nonexistent"), 0);
    }

    #[test]
    fn direct_children_named_returns_empty_for_a_childless_node() {
        let doc = parse_document("bare_node").expect("valid");
        let node = &doc.nodes()[0];
        assert!(direct_children_named(node, TAB_NODE_NAME).is_empty());
    }

    #[test]
    fn direct_children_named_does_not_recurse_into_grandchildren() {
        let raw = "layout {\n  wrapper {\n    tab name=\"nested-too-deep\" {}\n  }\n}\n";
        let doc = parse_document(raw).expect("valid");
        let layout = find_layout_node(&doc).expect("present");
        assert!(top_level_tabs(layout).is_empty());
    }

    #[test]
    fn top_level_tabs_counts_the_minimal_fixtures_two_bays() {
        let doc = parse_document(MINIMAL_GOLD_FIXTURE).expect("valid");
        let layout = find_layout_node(&doc).expect("present");
        assert_eq!(top_level_tabs(layout).len(), 2);
    }

    #[test]
    fn top_level_tabs_ignores_default_tab_template_itself() {
        let doc = parse_document(MINIMAL_GOLD_FIXTURE).expect("valid");
        let layout = find_layout_node(&doc).expect("present");
        let names: Vec<&str> = top_level_tabs(layout).iter().map(|t| node_name(t)).collect();
        assert!(names.iter().all(|name| *name == TAB_NODE_NAME));
    }

    #[test]
    fn top_level_tabs_is_empty_for_a_layout_with_no_tabs() {
        let raw = "layout {\n  default_tab_template {\n    pane\n  }\n}\n";
        let doc = parse_document(raw).expect("valid");
        let layout = find_layout_node(&doc).expect("present");
        assert!(top_level_tabs(layout).is_empty());
    }

    #[test]
    fn has_default_tab_template_true_for_the_minimal_fixture() {
        let doc = parse_document(MINIMAL_GOLD_FIXTURE).expect("valid");
        let layout = find_layout_node(&doc).expect("present");
        assert!(has_default_tab_template(layout));
    }

    #[test]
    fn has_default_tab_template_false_when_absent() {
        let raw = "layout {\n  tab name=\"x\" {}\n}\n";
        let doc = parse_document(raw).expect("valid");
        let layout = find_layout_node(&doc).expect("present");
        assert!(!has_default_tab_template(layout));
    }

    #[test]
    fn has_default_tab_template_false_when_duplicated() {
        let raw = "layout {\n  default_tab_template {\n    pane\n  }\n  default_tab_template {\n    pane\n  }\n  tab name=\"x\" {}\n}\n";
        let doc = parse_document(raw).expect("valid");
        let layout = find_layout_node(&doc).expect("present");
        assert!(
            !has_default_tab_template(layout),
            "a duplicated template is a defect, not silently accepted"
        );
    }

    #[test]
    fn node_string_property_reads_a_quoted_string_property() {
        let doc = parse_document("tab name=\"orchestrator\" {}").expect("valid");
        assert_eq!(
            node_string_property(&doc.nodes()[0], "name"),
            Some("orchestrator")
        );
    }

    #[test]
    fn node_string_property_none_when_property_absent() {
        let doc = parse_document("tab {}").expect("valid");
        assert_eq!(node_string_property(&doc.nodes()[0], "name"), None);
    }

    #[test]
    fn node_string_property_none_for_a_non_string_value() {
        let doc = parse_document("pane size=24 {}").expect("valid");
        assert_eq!(node_string_property(&doc.nodes()[0], "size"), None);
    }

    #[test]
    fn node_string_property_none_for_a_boolean_value() {
        let doc = parse_document("pane focus=true {}").expect("valid");
        assert_eq!(node_string_property(&doc.nodes()[0], "focus"), None);
    }

    #[test]
    fn tab_names_extracts_all_names_in_document_order() {
        let doc = parse_document(MINIMAL_GOLD_FIXTURE).expect("valid");
        let layout = find_layout_node(&doc).expect("present");
        assert_eq!(
            tab_names(layout),
            vec!["orchestrator".to_owned(), "watcher".to_owned()]
        );
    }

    #[test]
    fn tab_names_skips_a_tab_missing_its_name_property() {
        let raw = "layout {\n  tab name=\"a\" {}\n  tab {}\n  tab name=\"c\" {}\n}\n";
        let doc = parse_document(raw).expect("valid");
        let layout = find_layout_node(&doc).expect("present");
        assert_eq!(tab_names(layout), vec!["a".to_owned(), "c".to_owned()]);
        assert_eq!(top_level_tabs(layout).len(), 3, "the nameless tab still counts as a tab");
    }

    #[test]
    fn tab_names_empty_when_no_tabs_exist() {
        let doc = parse_document("layout {}").expect("valid");
        let layout = find_layout_node(&doc).expect("present");
        assert!(tab_names(layout).is_empty());
    }

    #[test]
    fn collect_plugin_locations_finds_both_fixture_plugins() {
        let doc = parse_document(MINIMAL_GOLD_FIXTURE).expect("valid");
        let locations = collect_plugin_locations(&doc);
        assert_eq!(locations.len(), 2);
        assert!(any_contains(&locations, "lattice-navigator.wasm"));
        assert!(any_contains(&locations, "glass-spine.wasm"));
    }

    #[test]
    fn collect_plugin_locations_empty_when_no_plugin_nodes_exist() {
        let raw = "layout {\n  tab name=\"x\" {\n    pane\n  }\n}\n";
        let doc = parse_document(raw).expect("valid");
        assert!(collect_plugin_locations(&doc).is_empty());
    }

    #[test]
    fn collect_plugin_locations_ignores_a_plugin_node_missing_location() {
        let raw = "layout {\n  pane {\n    plugin\n  }\n}\n";
        let doc = parse_document(raw).expect("valid");
        assert!(collect_plugin_locations(&doc).is_empty());
    }

    #[test]
    fn collect_plugin_locations_finds_deeply_nested_plugins() {
        let raw = "layout {\n  a {\n    b {\n      c {\n        plugin location=\"zellij:tab-bar\"\n      }\n    }\n  }\n}\n";
        let doc = parse_document(raw).expect("valid");
        let locations = collect_plugin_locations(&doc);
        assert_eq!(locations, vec!["zellij:tab-bar".to_owned()]);
    }

    #[test]
    fn collect_plugin_locations_collects_multiple_at_the_same_depth() {
        let raw = "layout {\n  pane {\n    plugin location=\"zellij:tab-bar\"\n  }\n  pane {\n    plugin location=\"zellij:status-bar\"\n  }\n}\n";
        let doc = parse_document(raw).expect("valid");
        assert_eq!(collect_plugin_locations(&doc).len(), 2);
    }

    #[test]
    fn collect_plugin_locations_does_not_confuse_a_non_plugin_node_named_location() {
        let raw = "layout {\n  location \"not a plugin node\"\n}\n";
        let doc = parse_document(raw).expect("valid");
        assert!(collect_plugin_locations(&doc).is_empty());
    }

    #[test]
    fn any_contains_true_when_a_substring_matches() {
        let items = vec!["file:/abs/glass-spine.wasm".to_owned()];
        assert!(any_contains(&items, "glass-spine.wasm"));
    }

    #[test]
    fn any_contains_false_when_nothing_matches() {
        let items = vec!["file:/abs/glass-spine.wasm".to_owned()];
        assert!(!any_contains(&items, "lattice-navigator.wasm"));
    }

    #[test]
    fn any_contains_false_on_an_empty_haystack() {
        assert!(!any_contains(&[], "anything"));
    }

    #[test]
    fn validate_gold_layout_end_to_end_on_the_minimal_fixture() {
        let report = validate_gold_layout(MINIMAL_GOLD_FIXTURE).expect("valid");
        assert_eq!(report.layout_node_count, 1);
        assert_eq!(report.tab_count, 2);
        assert_eq!(report.tab_names, vec!["orchestrator".to_owned(), "watcher".to_owned()]);
        assert!(report.has_template);
        assert_eq!(report.plugin_locations.len(), 2);
    }

    #[test]
    fn validate_gold_layout_propagates_a_parse_error() {
        let err = validate_gold_layout("layout {{{").expect_err("must fail");
        assert!(matches!(err, ValidateError::Parse(_)));
    }

    #[test]
    fn validate_gold_layout_errors_when_no_layout_node_exists() {
        let err = validate_gold_layout("something_else {}").expect_err("must fail");
        assert_eq!(err, ValidateError::MissingLayoutNode);
    }

    #[test]
    fn validate_gold_layout_reports_zero_tabs_honestly_rather_than_failing() {
        // A layout with a template but zero tabs is a legitimate (if
        // pointless) document at the pure KDL-structure level; policy
        // decisions like "must have exactly 11 tabs" belong to the CLI
        // layer's caller-supplied expectations, not this library function.
        let raw = "layout {\n  default_tab_template {\n    pane\n  }\n}\n";
        let report = validate_gold_layout(raw).expect("valid");
        assert_eq!(report.tab_count, 0);
        assert!(report.tab_names.is_empty());
    }

    #[test]
    fn validate_error_display_messages_are_distinct_and_non_empty() {
        let parse_msg = ValidateError::Parse("boom".to_owned()).to_string();
        let missing_msg = ValidateError::MissingLayoutNode.to_string();
        assert!(parse_msg.contains("boom"));
        assert!(missing_msg.contains(LAYOUT_NODE_NAME));
        assert_ne!(parse_msg, missing_msg);
    }

    #[test]
    fn validate_error_equality_distinguishes_variants() {
        assert_eq!(ValidateError::MissingLayoutNode, ValidateError::MissingLayoutNode);
        assert_ne!(
            ValidateError::Parse("a".to_owned()),
            ValidateError::Parse("b".to_owned())
        );
        assert_ne!(ValidateError::MissingLayoutNode, ValidateError::Parse("x".to_owned()));
    }

    #[test]
    fn gold_layout_report_equality_and_clone_are_well_formed() {
        let report_a = validate_gold_layout(MINIMAL_GOLD_FIXTURE).expect("valid");
        let report_b = report_a.clone();
        assert_eq!(report_a, report_b);
    }

    #[test]
    fn realistic_eleven_tab_fixture_reports_eleven_tabs_in_order() {
        let bay_ids = [
            "orchestrator",
            "watcher",
            "workspace-1",
            "workspace-2",
            "fleet-alpha",
            "fleet-beta",
            "fleet-gamma",
            "social-research",
            "hermes",
            "zen",
            "fabric",
        ];
        let mut raw = String::from(
            "layout {\n  default_tab_template {\n    pane split_direction=\"vertical\" {\n      pane size=24 name=\"side\" {\n        plugin location=\"file:/x/lattice-navigator.wasm\"\n      }\n      pane split_direction=\"vertical\" {\n        children\n      }\n      pane size=42 name=\"glass\" {\n        plugin location=\"file:/x/glass-spine.wasm\"\n      }\n    }\n  }\n",
        );
        for bay in bay_ids {
            write!(
                raw,
                "  tab name=\"{bay}\" {{\n    pane size=\"50%\" name=\"seat\"\n    pane split_direction=\"horizontal\" size=\"50%\" {{\n      pane size=\"50%\" name=\"monitor\"\n      pane size=\"50%\" name=\"shell\"\n    }}\n  }}\n"
            )
            .expect("writing to a String never fails");
        }
        raw.push_str("}\n");

        let report = validate_gold_layout(&raw).expect("valid");
        assert_eq!(report.tab_count, 11);
        assert_eq!(report.tab_names, bay_ids.map(str::to_owned).to_vec());
        assert!(report.has_template);
        assert!(any_contains(&report.plugin_locations, "lattice-navigator.wasm"));
        assert!(any_contains(&report.plugin_locations, "glass-spine.wasm"));
    }

    #[test]
    fn a_missing_default_tab_template_is_reported_but_does_not_fail_parsing() {
        let raw = "layout {\n  tab name=\"orchestrator\" {}\n  tab name=\"watcher\" {}\n}\n";
        let report = validate_gold_layout(raw).expect("valid");
        assert!(!report.has_template);
        assert_eq!(report.tab_count, 2);
    }

    #[test]
    fn node_name_distinguishes_plugin_from_pane() {
        let doc = parse_document("plugin location=\"x\"\npane {}\n").expect("valid");
        assert_eq!(node_name(&doc.nodes()[0]), PLUGIN_NODE_NAME);
        assert_eq!(node_name(&doc.nodes()[1]), "pane");
    }

    #[test]
    fn default_tab_template_constant_matches_the_zellij_reserved_word() {
        // Pinned against `zellij-utils 0.43.1`'s own
        // `KdlLayoutParser::is_a_reserved_word` list (verified by direct
        // source read, G6-open — zellij is MIT).
        assert_eq!(DEFAULT_TAB_TEMPLATE_NODE_NAME, "default_tab_template");
    }
}
