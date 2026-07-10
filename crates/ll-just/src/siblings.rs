//! The dry-run siblings check (T5.1): detects the `-json` observe twins of
//! heavier recipes (`P5_OPS_SUBSTRATES_SCHEMATICS_LL20260707.md` §9 —
//! "the `-json` siblings are the dry-run pattern (observe twins of heavier
//! recipes)"). Pairing detection is a PURE PREDICATE, entirely independent
//! of classification: a base recipe's OWN class is whatever
//! [`crate::classify::Classifier`] proves it to be from its own signals,
//! and a `-json` sibling's OWN class is likewise proven purely from its OWN
//! signals — a `-json` name alone never elevates or lowers EITHER
//! recipe's classification (N1 remediation, HIGH: `crate::classify` used to
//! carry a same-suffix fallback that re-classified an `X-json` recipe with
//! an unprovable body using sibling `X`'s class; that fallback was removed
//! entirely, since it could only ever launder an unprovable body, never
//! confirm a genuinely safe one). The functions in this module never grant
//! a class or a run path to anything — they only ever answer "does this
//! name pair with that name", for callers building human-facing pairing
//! displays (e.g. a `-json` dry-run hint next to its heavier sibling).

use crate::dump::JustDump;

/// One detected base/dry-run pair: `base` is the heavier recipe, `dry_run`
/// is its `-json`-suffixed sibling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiblingPair {
    /// The base (non-`-json`) recipe name.
    pub base: String,
    /// The `-json`-suffixed dry-run sibling's recipe name.
    pub dry_run: String,
}

/// Detects every `-json` dry-run sibling pair in `dump`: a recipe `X-json`
/// pairs with `X` if — and only if — `X` also exists in the dump. Returned
/// in alphabetical order by `base`.
#[must_use]
pub fn dry_run_siblings(dump: &JustDump) -> Vec<SiblingPair> {
    let mut out: Vec<SiblingPair> = dump
        .recipe_names()
        .filter_map(|name| {
            let base = name.strip_suffix("-json")?;
            dump.recipe(base).is_some().then(|| SiblingPair {
                base: base.to_string(),
                dry_run: name.to_string(),
            })
        })
        .collect();
    out.sort_by(|a, b| a.base.cmp(&b.base));
    out
}

/// Returns the base recipe name if `name` is a `-json`-suffixed recipe
/// whose base also exists in `dump`, `None` otherwise (either `name` is not
/// `-json`-suffixed, or its stripped base is not itself a recipe in the
/// dump).
#[must_use]
pub fn is_dry_run_sibling(dump: &JustDump, name: &str) -> Option<String> {
    let base = name.strip_suffix("-json")?;
    dump.recipe(base).map(|_| base.to_string())
}

/// Returns the `-json` dry-run sibling name for `base`, if one exists in
/// `dump`.
#[must_use]
pub fn find_dry_run_sibling(dump: &JustDump, base: &str) -> Option<String> {
    let candidate = format!("{base}-json");
    dump.recipe(&candidate).map(|_| candidate)
}

#[cfg(test)]
mod tests {
    use super::{dry_run_siblings, find_dry_run_sibling, is_dry_run_sibling, SiblingPair};
    use crate::dump::JustDump;

    fn dump_with_names(names: &[&str]) -> JustDump {
        let entries: Vec<String> = names.iter().map(|n| format!(r#""{n}": {{"name": "{n}"}}"#)).collect();
        let json = format!(r#"{{"recipes": {{{}}}}}"#, entries.join(", "));
        JustDump::parse(&json).expect("test fixture parses")
    }

    #[test]
    fn detects_a_single_sibling_pair() {
        let dump = dump_with_names(&["factory-cockpit", "factory-cockpit-json"]);
        let pairs = dry_run_siblings(&dump);
        assert_eq!(
            pairs,
            vec![SiblingPair {
                base: "factory-cockpit".to_string(),
                dry_run: "factory-cockpit-json".to_string()
            }]
        );
    }

    #[test]
    fn no_pair_when_base_is_absent() {
        let dump = dump_with_names(&["factory-cockpit-json"]);
        assert!(dry_run_siblings(&dump).is_empty());
    }

    #[test]
    fn no_pair_when_only_base_present() {
        let dump = dump_with_names(&["factory-cockpit"]);
        assert!(dry_run_siblings(&dump).is_empty());
    }

    #[test]
    fn detects_multiple_independent_pairs() {
        let dump = dump_with_names(&["a", "a-json", "b", "b-json", "c"]);
        let pairs = dry_run_siblings(&dump);
        assert_eq!(pairs.len(), 2);
        assert_eq!(pairs[0].base, "a");
        assert_eq!(pairs[1].base, "b");
    }

    #[test]
    fn pairs_are_returned_in_alphabetical_base_order() {
        let dump = dump_with_names(&["zzz", "zzz-json", "aaa", "aaa-json"]);
        let pairs = dry_run_siblings(&dump);
        assert_eq!(pairs.iter().map(|p| p.base.as_str()).collect::<Vec<_>>(), vec!["aaa", "zzz"]);
    }

    #[test]
    fn empty_dump_has_no_pairs() {
        let dump = dump_with_names(&[]);
        assert!(dry_run_siblings(&dump).is_empty());
    }

    #[test]
    fn a_recipe_literally_named_json_is_not_mistaken_for_a_suffix() {
        // "json" itself has no "-json" suffix to strip (strip_suffix would
        // need a preceding hyphen).
        let dump = dump_with_names(&["json"]);
        assert!(dry_run_siblings(&dump).is_empty());
    }

    #[test]
    fn a_name_ending_exactly_in_the_suffix_with_no_base_text_has_no_pair() {
        // "-json" alone strips to an empty base, which cannot be a real
        // recipe name.
        let dump = dump_with_names(&["-json"]);
        assert!(dry_run_siblings(&dump).is_empty());
    }

    #[test]
    fn chained_suffix_only_pairs_the_immediate_base() {
        let dump = dump_with_names(&["a-json-json", "a-json"]);
        let pairs = dry_run_siblings(&dump);
        assert_eq!(pairs, vec![SiblingPair { base: "a-json".to_string(), dry_run: "a-json-json".to_string() }]);
    }

    #[test]
    fn is_dry_run_sibling_returns_base_when_pair_exists() {
        let dump = dump_with_names(&["factory-cockpit", "factory-cockpit-json"]);
        assert_eq!(is_dry_run_sibling(&dump, "factory-cockpit-json"), Some("factory-cockpit".to_string()));
    }

    #[test]
    fn is_dry_run_sibling_none_when_not_json_suffixed() {
        let dump = dump_with_names(&["factory-cockpit"]);
        assert_eq!(is_dry_run_sibling(&dump, "factory-cockpit"), None);
    }

    #[test]
    fn is_dry_run_sibling_none_when_base_absent() {
        let dump = dump_with_names(&["factory-cockpit-json"]);
        assert_eq!(is_dry_run_sibling(&dump, "factory-cockpit-json"), None);
    }

    #[test]
    fn is_dry_run_sibling_none_for_unrelated_name() {
        let dump = dump_with_names(&["factory-cockpit", "factory-cockpit-json"]);
        assert_eq!(is_dry_run_sibling(&dump, "gate"), None);
    }

    #[test]
    fn find_dry_run_sibling_returns_json_name_when_present() {
        let dump = dump_with_names(&["factory-cockpit", "factory-cockpit-json"]);
        assert_eq!(find_dry_run_sibling(&dump, "factory-cockpit"), Some("factory-cockpit-json".to_string()));
    }

    #[test]
    fn find_dry_run_sibling_none_when_json_sibling_absent() {
        let dump = dump_with_names(&["factory-cockpit"]);
        assert_eq!(find_dry_run_sibling(&dump, "factory-cockpit"), None);
    }

    #[test]
    fn find_dry_run_sibling_none_for_recipe_not_in_dump() {
        let dump = dump_with_names(&["factory-cockpit"]);
        assert_eq!(find_dry_run_sibling(&dump, "does-not-exist"), None);
    }

    #[test]
    fn find_and_is_dry_run_sibling_are_inverse_operations() {
        let dump = dump_with_names(&["factory-cockpit", "factory-cockpit-json"]);
        let dry_run = find_dry_run_sibling(&dump, "factory-cockpit").expect("pair exists");
        let base = is_dry_run_sibling(&dump, &dry_run).expect("pair exists");
        assert_eq!(base, "factory-cockpit");
    }

    #[test]
    fn sibling_pair_equality_is_structural() {
        let a = SiblingPair { base: "x".to_string(), dry_run: "x-json".to_string() };
        let b = SiblingPair { base: "x".to_string(), dry_run: "x-json".to_string() };
        assert_eq!(a, b);
    }

    #[test]
    fn sibling_pair_inequality_when_base_differs() {
        let a = SiblingPair { base: "x".to_string(), dry_run: "x-json".to_string() };
        let b = SiblingPair { base: "y".to_string(), dry_run: "y-json".to_string() };
        assert_ne!(a, b);
    }

    #[test]
    fn clone_produces_equal_sibling_pair() {
        let a = SiblingPair { base: "x".to_string(), dry_run: "x-json".to_string() };
        assert_eq!(a.clone(), a);
    }

    // ---- Real corpus verification (vendored R-7 fixture) ------------------

    fn load_vendored_dump() -> JustDump {
        let json = include_str!("../tests/fixtures/outer-justfile-dump.json");
        JustDump::parse(json).expect("vendored fixture parses")
    }

    #[test]
    fn vendored_fixture_detects_known_sibling_pairs() {
        let dump = load_vendored_dump();
        let pairs = dry_run_siblings(&dump);
        let bases: Vec<&str> = pairs.iter().map(|p| p.base.as_str()).collect();
        for expected in ["factory-cockpit", "factory-compost", "factory-context", "factory-security", "factory-status"] {
            assert!(bases.contains(&expected), "missing expected sibling base '{expected}'; found {bases:?}");
        }
    }

    #[test]
    fn vendored_fixture_every_pair_has_both_recipes_present() {
        let dump = load_vendored_dump();
        for pair in dry_run_siblings(&dump) {
            assert!(dump.recipe(&pair.base).is_some());
            assert!(dump.recipe(&pair.dry_run).is_some());
        }
    }

    #[test]
    fn vendored_fixture_pair_count_is_a_reasonable_fraction_of_the_corpus() {
        let dump = load_vendored_dump();
        let pairs = dry_run_siblings(&dump);
        assert!(!pairs.is_empty());
        assert!(pairs.len() < dump.recipe_count());
    }

    #[test]
    fn vendored_fixture_cci_json_pairs_with_cci() {
        let dump = load_vendored_dump();
        assert_eq!(find_dry_run_sibling(&dump, "cci"), Some("cci-json".to_string()));
    }

    #[test]
    fn vendored_fixture_gate_has_no_json_sibling() {
        let dump = load_vendored_dump();
        assert_eq!(find_dry_run_sibling(&dump, "gate"), None);
    }
}
