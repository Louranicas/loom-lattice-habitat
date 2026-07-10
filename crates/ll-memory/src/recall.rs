//! `ll-memory::recall` — an offline, std-only content index over a
//! [`CapsuleStore`]'s capsules (P7-2, `SPEC_p6-p8-completion-and-seal_
//! LL20260707.md` §2): `CapsuleStore` persists and tamper-verifies but
//! cannot find a capsule by content (`store.rs:178-239` never exposed a
//! search). This module adds that search behind [`recall`], plus a thin
//! [`remember`] wrapper that closes a real trap in the store's own API.
//!
//! ## The index is derived state, never authoritative
//!
//! [`RecallIndex`] is built entirely from a [`CapsuleStore`]'s *current*
//! capsules ([`RecallIndex::build`]) — it is never itself persisted and
//! never consulted as ground truth for anything. [`recall`] rebuilds one
//! fresh on every call, so a caller never needs to remember to invalidate a
//! stale cached index after `store.admit`: the result is always consistent
//! with whatever `store` currently holds. If this were ever cached across
//! calls instead, that cache would need to be proven not to drift from the
//! store the same way `ll-memory::graph`'s vault-staleness audit proves an
//! *exported* copy has not drifted — recomputing fresh avoids that whole
//! class of bug entirely.
//!
//! ## `remember` closes the naive-genesis trap
//!
//! [`Capsule::genesis`] always chains onto [`ll_core::genesis_hash`] — correct
//! only for the very first capsule ever admitted. A caller that reaches for
//! `genesis` a second time (naively assuming "the first thing I say is
//! always a fresh chain") gets `CapsuleStore::admit`'s own
//! [`crate::store::StoreError::ChainMismatch`] the moment the store already
//! holds anything. [`remember`] always reads
//! [`CapsuleStore::expected_next_prev_hash`] first and chains onto THAT via
//! [`Capsule::chained`] — correct whether `store` is empty or not — then
//! admits through [`CapsuleStore::admit`] directly (never touching store
//! internals, never a second, competing writer).
//!
//! This module deliberately never links `ll_loom` (the crate that owns the
//! receipted single-door metabolize policy over admission,
//! [`ll_loom::metabolize::MetabolizeDoor`]): `ll-loom` already depends on
//! `ll-memory`, so the reverse edge would be a dependency cycle. A caller
//! wanting a receipted admission mints its own receipt at its own layer
//! (e.g. `ll-cli`'s `lattice remember` verb, via its own
//! `ll_core::ReceiptChain` — the same one-writer pattern
//! `cmd::just`/`cmd::runbook` already established) — this crate stays
//! receipt-free, matching its own boundary law.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;
use thiserror::Error;

use crate::capsule::{Capsule, CapsuleAuthority, CapsuleError};
use crate::store::{CapsuleStore, StoreError};

/// Tokenizes `text` into lowercase, alphanumeric words: splits on every
/// non-alphanumeric character (Unicode-aware — this is not an ASCII-only
/// charset rule like `ll_core::ids`' identifier validation), lowercases
/// each resulting word, and drops empty runs (so runs of punctuation/
/// whitespace never produce a spurious empty token).
#[must_use]
pub fn tokenize(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|word| !word.is_empty())
        .map(str::to_lowercase)
        .collect()
}

/// Flattens a capsule's `content` into the text [`tokenize`] indexes: a
/// JSON string's own text verbatim, or (for any other JSON shape — object,
/// array, number, bool) that value's compact JSON serialization, so
/// non-string content still contributes its keys/values as searchable
/// tokens rather than being silently unindexed.
fn content_text(content: &Value) -> String {
    match content {
        Value::String(s) => s.clone(),
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

/// An inverted token -> capsule-index map built from a [`CapsuleStore`]'s
/// capsules. Entirely DERIVED state (see the module docs): never persisted,
/// never authoritative, always safe to discard and rebuild via
/// [`Self::build`].
#[derive(Debug, Clone, Default)]
pub struct RecallIndex {
    tokens: BTreeMap<String, BTreeSet<usize>>,
}

impl RecallIndex {
    /// Rebuilds a fresh index from every capsule currently in `store`.
    #[must_use]
    pub fn build(store: &CapsuleStore) -> Self {
        let mut tokens: BTreeMap<String, BTreeSet<usize>> = BTreeMap::new();
        for (index, capsule) in store.capsules().iter().enumerate() {
            for token in tokenize(&content_text(&capsule.content)) {
                tokens.entry(token).or_default().insert(index);
            }
        }
        Self { tokens }
    }

    /// Returns `true` if this index recorded no tokens at all (an empty
    /// store, or a store whose every capsule tokenizes to nothing).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.tokens.is_empty()
    }

    /// Returns the number of distinct tokens this index has recorded.
    #[must_use]
    pub fn token_count(&self) -> usize {
        self.tokens.len()
    }

    /// Returns the capsule indices recorded against `token` (already
    /// lowercased by the caller — this is a raw lookup, not a tokenizing
    /// search; see [`recall`] for the ranked, tokenizing entry point), in
    /// ascending order. Returns an empty `Vec` for an unknown token.
    #[must_use]
    pub fn indices_for(&self, token: &str) -> Vec<usize> {
        self.tokens
            .get(token)
            .map(|set| set.iter().copied().collect())
            .unwrap_or_default()
    }
}

/// One ranked [`recall`] hit: a capsule that matched every distinct token in
/// the query (AND-match), together with enough of its state that a caller
/// never needs a second round trip to the store just to read it back.
#[derive(Debug, Clone, PartialEq)]
pub struct RecallHit {
    /// The capsule's position in the store (its chain-order index).
    pub index: usize,
    /// The capsule's sealed `content_hash`.
    pub content_hash: String,
    /// The capsule's content.
    pub content: Value,
    /// The capsule's authority at recall time (`Advisory` capsules are
    /// still fully readable — recall never filters them out).
    pub authority: CapsuleAuthority,
    /// The total token-occurrence count summed across every matched query
    /// token — the ranking key [`recall`] sorts by (descending).
    pub score: usize,
}

/// Ranked, AND-match, offline content recall over `store`'s capsules.
///
/// `query` is tokenized the same way capsule content is (see [`tokenize`]).
/// A capsule qualifies only if it contains EVERY *distinct* query token at
/// least once — AND semantics, not OR/fuzzy matching (a query repeating the
/// same word twice does not raise the bar; only distinct tokens count
/// toward the requirement). Among qualifying capsules, results are ordered
/// by descending `score` (total occurrence count summed across the matched
/// query tokens), then by ascending capsule index as a **deterministic
/// tie-break** (earliest-admitted first — never dependent on hash-map
/// iteration order). At most `limit` hits are returned.
///
/// An empty query (or one that tokenizes to nothing — e.g. only
/// punctuation) matches nothing: the AND-match over an empty required-token
/// set is defined here as "no capsules qualify", not "every capsule
/// qualifies" — the least-surprising behaviour for a search command.
///
/// Every call rebuilds a fresh [`RecallIndex`] from `store` (see the module
/// docs on why the index is always derived, never cached) — the result is
/// always consistent with `store`'s current contents, including capsules
/// admitted since the previous call.
#[must_use]
pub fn recall(store: &CapsuleStore, query: &str, limit: usize) -> Vec<RecallHit> {
    let distinct_query_tokens: BTreeSet<String> = tokenize(query).into_iter().collect();
    if distinct_query_tokens.is_empty() {
        return Vec::new();
    }
    let index = RecallIndex::build(store);
    let mut matched_token_count: BTreeMap<usize, usize> = BTreeMap::new();
    let mut occurrence_totals: BTreeMap<usize, usize> = BTreeMap::new();
    for token in &distinct_query_tokens {
        for capsule_index in index.indices_for(token) {
            *matched_token_count.entry(capsule_index).or_insert(0) += 1;
            let capsule = &store.capsules()[capsule_index];
            let occurrences = tokenize(&content_text(&capsule.content))
                .iter()
                .filter(|found| *found == token)
                .count();
            *occurrence_totals.entry(capsule_index).or_insert(0) += occurrences;
        }
    }
    let required = distinct_query_tokens.len();
    let mut hits: Vec<RecallHit> = matched_token_count
        .into_iter()
        .filter(|(_, matched)| *matched == required)
        .map(|(capsule_index, _)| {
            let capsule = &store.capsules()[capsule_index];
            RecallHit {
                index: capsule_index,
                content_hash: capsule.content_hash.clone(),
                content: capsule.content.clone(),
                authority: capsule.authority,
                score: occurrence_totals.get(&capsule_index).copied().unwrap_or(0),
            }
        })
        .collect();
    hits.sort_by(|a, b| b.score.cmp(&a.score).then(a.index.cmp(&b.index)));
    hits.truncate(limit);
    hits
}

/// The single error type returned by [`remember`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RecallError {
    /// The offered content failed [`Capsule`] construction (currently only
    /// reachable for JSON `null` content, since `prev_hash` is always the
    /// store's own well-formed tip).
    #[error("failed to construct a capsule to remember: {0}")]
    Capsule(#[from] CapsuleError),
    /// The store refused to admit the newly constructed capsule.
    #[error("failed to admit the remembered capsule: {0}")]
    Store(#[from] StoreError),
}

/// The capsule [`remember`] admitted: enough to identify it without a
/// second round trip through the store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RememberedCapsule {
    /// The new capsule's position (chain-order index) in the store.
    pub index: usize,
    /// The new capsule's sealed `content_hash`.
    pub content_hash: String,
}

/// Admits `content` as a new capsule chained onto `store`'s CURRENT tip —
/// see the module docs' "remember closes the naive-genesis trap" section
/// for why this always reads [`CapsuleStore::expected_next_prev_hash`]
/// first rather than reaching for [`Capsule::genesis`].
///
/// This is a thin wrapper: it calls [`CapsuleStore::admit`] directly (never
/// writing store internals) and mints no receipt of its own (this crate
/// stays receipt-free by design — see the module docs).
///
/// # Errors
///
/// Returns [`RecallError::Capsule`] if `content` is JSON `null`, or
/// [`RecallError::Store`] if `store.admit` refuses the newly constructed
/// capsule (not expected in the single-writer case this function always
/// produces a correctly-chained capsule for, but a concurrent mutation of
/// the same store from elsewhere could still race it — that race must
/// surface as an honest error, never a panic).
pub fn remember(store: &mut CapsuleStore, content: Value) -> Result<RememberedCapsule, RecallError> {
    let tip = store.expected_next_prev_hash();
    let capsule = Capsule::chained(content, tip)?;
    let content_hash = capsule.content_hash.clone();
    store.admit(capsule)?;
    Ok(RememberedCapsule {
        index: store.len() - 1,
        content_hash,
    })
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use serde_json::json;

    use super::{
        content_text, recall, remember, tokenize, RecallError, RecallIndex, RememberedCapsule,
    };
    use crate::capsule::{Capsule, CapsuleAuthority, CapsuleError};
    use crate::store::CapsuleStore;

    static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn unique_test_path(label: &str) -> PathBuf {
        let n = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ll-memory-recall-test-{}-{label}-{n}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create unique test dir");
        dir.join("capsules.json")
    }

    fn cleanup(path: &std::path::Path) {
        if let Some(dir) = path.parent() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    fn store_with(label: &str, contents: &[serde_json::Value]) -> (CapsuleStore, PathBuf) {
        let path = unique_test_path(label);
        let mut store = CapsuleStore::open(&path).expect("opens");
        for content in contents {
            let tip = store.expected_next_prev_hash();
            store
                .admit(Capsule::chained(content.clone(), tip).expect("valid"))
                .expect("admits");
        }
        (store, path)
    }

    // ---- tokenize -----------------------------------------------------------

    #[test]
    fn tokenize_splits_on_whitespace() {
        assert_eq!(tokenize("the quick fox"), vec!["the", "quick", "fox"]);
    }

    #[test]
    fn tokenize_lowercases_every_word() {
        assert_eq!(tokenize("HELLO World"), vec!["hello", "world"]);
    }

    #[test]
    fn tokenize_drops_punctuation() {
        assert_eq!(tokenize("gate: green!"), vec!["gate", "green"]);
    }

    #[test]
    fn tokenize_collapses_repeated_separators_without_empty_tokens() {
        assert_eq!(tokenize("a,,,b"), vec!["a", "b"]);
    }

    #[test]
    fn tokenize_of_empty_string_is_empty() {
        assert!(tokenize("").is_empty());
    }

    #[test]
    fn tokenize_of_only_punctuation_is_empty() {
        assert!(tokenize("!!! ... ???").is_empty());
    }

    #[test]
    fn tokenize_keeps_numbers_as_tokens() {
        assert_eq!(tokenize("gate 42 green"), vec!["gate", "42", "green"]);
    }

    #[test]
    fn tokenize_keeps_alphanumeric_mixed_words_intact() {
        assert_eq!(tokenize("v2 gate9000"), vec!["v2", "gate9000"]);
    }

    #[test]
    fn tokenize_splits_on_underscore_and_hyphen() {
        assert_eq!(tokenize("snake_case kebab-case"), vec!["snake", "case", "kebab", "case"]);
    }

    #[test]
    fn tokenize_handles_unicode_letters() {
        assert_eq!(tokenize("caf\u{e9} noir"), vec!["caf\u{e9}", "noir"]);
    }

    #[test]
    fn tokenize_is_deterministic() {
        assert_eq!(tokenize("hello world"), tokenize("hello world"));
    }

    // ---- content_text ---------------------------------------------------------

    #[test]
    fn content_text_of_a_string_is_the_string_itself() {
        assert_eq!(content_text(&json!("hello")), "hello");
    }

    #[test]
    fn content_text_of_an_object_serializes_keys_and_values() {
        let text = content_text(&json!({"gate": "green"}));
        assert!(text.contains("gate"));
        assert!(text.contains("green"));
    }

    #[test]
    fn content_text_of_a_number_stringifies_it() {
        assert_eq!(content_text(&json!(42)), "42");
    }

    #[test]
    fn content_text_of_an_array_serializes_every_element() {
        let text = content_text(&json!(["a", "b", "c"]));
        assert!(text.contains('a') && text.contains('b') && text.contains('c'));
    }

    // ---- RecallIndex ------------------------------------------------------------

    #[test]
    fn recall_index_over_empty_store_is_empty() {
        let (store, path) = store_with("index-empty", &[]);
        let index = RecallIndex::build(&store);
        assert!(index.is_empty());
        assert_eq!(index.token_count(), 0);
        cleanup(&path);
    }

    #[test]
    fn recall_index_over_a_single_capsule_records_its_tokens() {
        let (store, path) = store_with("index-single", &[json!("gate green")]);
        let index = RecallIndex::build(&store);
        assert_eq!(index.token_count(), 2);
        assert_eq!(index.indices_for("gate"), vec![0]);
        assert_eq!(index.indices_for("green"), vec![0]);
        cleanup(&path);
    }

    #[test]
    fn recall_index_indices_for_unknown_token_is_empty() {
        let (store, path) = store_with("index-unknown", &[json!("gate")]);
        let index = RecallIndex::build(&store);
        assert!(index.indices_for("nonexistent").is_empty());
        cleanup(&path);
    }

    #[test]
    fn recall_index_shared_token_across_capsules_lists_both_ascending() {
        let (store, path) = store_with("index-shared", &[json!("gate one"), json!("gate two")]);
        let index = RecallIndex::build(&store);
        assert_eq!(index.indices_for("gate"), vec![0, 1]);
        cleanup(&path);
    }

    #[test]
    fn recall_index_indices_are_deduplicated_within_one_capsule() {
        let (store, path) = store_with("index-dedup", &[json!("gate gate gate")]);
        let index = RecallIndex::build(&store);
        assert_eq!(index.indices_for("gate"), vec![0]);
        cleanup(&path);
    }

    #[test]
    fn recall_index_indexes_non_string_content_generically() {
        let (store, path) = store_with("index-object", &[json!({"finding": "stale"})]);
        let index = RecallIndex::build(&store);
        assert!(!index.indices_for("stale").is_empty());
        cleanup(&path);
    }

    #[test]
    fn recall_index_debug_format_does_not_panic() {
        let (store, path) = store_with("index-debug", &[json!("gate")]);
        let index = RecallIndex::build(&store);
        assert!(format!("{index:?}").contains("RecallIndex"));
        cleanup(&path);
    }

    #[test]
    fn recall_index_default_is_empty() {
        let index = RecallIndex::default();
        assert!(index.is_empty());
        assert!(index.indices_for("anything").is_empty());
    }

    // ---- recall(): AND-match semantics --------------------------------------------

    #[test]
    fn recall_finds_a_single_matching_capsule() {
        let (store, path) = store_with("recall-single", &[json!("the gate is green")]);
        let hits = recall(&store, "green", 10);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].index, 0);
        cleanup(&path);
    }

    #[test]
    fn recall_requires_all_distinct_query_tokens_and_semantics() {
        let (store, path) = store_with(
            "recall-and",
            &[json!("gate green"), json!("gate only"), json!("green only")],
        );
        let hits = recall(&store, "gate green", 10);
        assert_eq!(hits.len(), 1, "only the capsule with BOTH tokens qualifies");
        assert_eq!(hits[0].index, 0);
        cleanup(&path);
    }

    #[test]
    fn recall_excludes_capsules_matching_only_some_query_tokens() {
        let (store, path) = store_with("recall-partial", &[json!("gate only")]);
        let hits = recall(&store, "gate green", 10);
        assert!(hits.is_empty());
        cleanup(&path);
    }

    #[test]
    fn recall_repeated_query_word_does_not_lower_the_and_bar() {
        let (store, path) = store_with("recall-repeat", &[json!("gate only")]);
        let hits = recall(&store, "gate gate green", 10);
        assert!(hits.is_empty(), "the missing distinct token 'green' must still be required");
        cleanup(&path);
    }

    #[test]
    fn recall_is_case_insensitive() {
        let (store, path) = store_with("recall-case", &[json!("Gate Green")]);
        let hits = recall(&store, "GATE green", 10);
        assert_eq!(hits.len(), 1);
        cleanup(&path);
    }

    #[test]
    fn recall_empty_query_matches_nothing() {
        let (store, path) = store_with("recall-empty-query", &[json!("gate green")]);
        assert!(recall(&store, "", 10).is_empty());
        cleanup(&path);
    }

    #[test]
    fn recall_punctuation_only_query_matches_nothing() {
        let (store, path) = store_with("recall-punct-query", &[json!("gate green")]);
        assert!(recall(&store, "!!!", 10).is_empty());
        cleanup(&path);
    }

    #[test]
    fn recall_over_empty_store_matches_nothing() {
        let (store, path) = store_with("recall-empty-store", &[]);
        assert!(recall(&store, "gate", 10).is_empty());
        cleanup(&path);
    }

    #[test]
    fn recall_never_mutates_the_store() {
        let (store, path) = store_with("recall-no-mutate", &[json!("gate green")]);
        let before = store.len();
        let _ = recall(&store, "gate", 10);
        assert_eq!(store.len(), before);
        cleanup(&path);
    }

    // ---- recall(): ranking + tie-break + limit ------------------------------------

    #[test]
    fn recall_ranks_by_descending_occurrence_score() {
        let (store, path) = store_with(
            "recall-rank",
            &[json!("gate gate gate"), json!("gate")],
        );
        let hits = recall(&store, "gate", 10);
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].index, 0, "the triple-occurrence capsule ranks first");
        assert!(hits[0].score > hits[1].score);
        cleanup(&path);
    }

    #[test]
    fn recall_tie_breaks_equal_scores_by_ascending_index() {
        let (store, path) = store_with("recall-tie-break", &[json!("gate"), json!("gate")]);
        let hits = recall(&store, "gate", 10);
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].index, 0);
        assert_eq!(hits[1].index, 1);
        assert_eq!(hits[0].score, hits[1].score);
        cleanup(&path);
    }

    #[test]
    fn recall_bounds_results_to_the_limit() {
        let (store, path) = store_with(
            "recall-limit",
            &[json!("gate a"), json!("gate b"), json!("gate c")],
        );
        let hits = recall(&store, "gate", 2);
        assert_eq!(hits.len(), 2);
        cleanup(&path);
    }

    #[test]
    fn recall_limit_of_zero_returns_no_hits() {
        let (store, path) = store_with("recall-limit-zero", &[json!("gate")]);
        assert!(recall(&store, "gate", 0).is_empty());
        cleanup(&path);
    }

    #[test]
    fn recall_limit_larger_than_matches_returns_all_matches() {
        let (store, path) = store_with("recall-limit-large", &[json!("gate")]);
        let hits = recall(&store, "gate", 1_000);
        assert_eq!(hits.len(), 1);
        cleanup(&path);
    }

    // ---- recall(): reflects live store state (derived, never cached) -------------

    #[test]
    fn recall_reflects_capsules_admitted_after_the_previous_call() {
        let (mut store, path) = store_with("recall-live", &[json!("gate one")]);
        assert!(recall(&store, "two", 10).is_empty());
        let tip = store.expected_next_prev_hash();
        store
            .admit(Capsule::chained(json!("gate two"), tip).expect("valid"))
            .expect("admits");
        let hits = recall(&store, "two", 10);
        assert_eq!(hits.len(), 1, "a fresh recall call must see the newly admitted capsule");
        cleanup(&path);
    }

    // ---- recall(): hit content fidelity --------------------------------------------

    #[test]
    fn recall_hit_carries_the_capsules_content_hash() {
        let (store, path) = store_with("recall-hash", &[json!("gate green")]);
        let hits = recall(&store, "gate", 10);
        assert_eq!(hits[0].content_hash, store.capsules()[0].content_hash);
        cleanup(&path);
    }

    #[test]
    fn recall_hit_carries_the_capsules_full_content() {
        let (store, path) = store_with("recall-content", &[json!("gate green")]);
        let hits = recall(&store, "gate", 10);
        assert_eq!(hits[0].content, json!("gate green"));
        cleanup(&path);
    }

    #[test]
    fn recall_hit_carries_the_capsules_authority() {
        let path = unique_test_path("recall-authority");
        let mut store = CapsuleStore::open(&path).expect("opens");
        let capsule = Capsule::genesis(json!("gate green"))
            .expect("valid")
            .with_authority(CapsuleAuthority::Advisory);
        store.admit(capsule).expect("admits");
        let hits = recall(&store, "gate", 10);
        assert_eq!(hits[0].authority, CapsuleAuthority::Advisory);
        cleanup(&path);
    }

    #[test]
    fn recall_includes_advisory_capsules() {
        let path = unique_test_path("recall-includes-advisory");
        let mut store = CapsuleStore::open(&path).expect("opens");
        let capsule = Capsule::genesis(json!("gate green"))
            .expect("valid")
            .with_authority(CapsuleAuthority::Advisory);
        store.admit(capsule).expect("admits");
        assert_eq!(recall(&store, "gate", 10).len(), 1, "recall never filters out Advisory capsules");
        cleanup(&path);
    }

    #[test]
    fn recall_hit_is_clonable_and_debug_formattable() {
        let (store, path) = store_with("recall-hit-debug", &[json!("gate")]);
        let hits = recall(&store, "gate", 10);
        let cloned = hits[0].clone();
        assert_eq!(cloned, hits[0]);
        assert!(format!("{:?}", hits[0]).contains("RecallHit"));
        cleanup(&path);
    }

    // ---- remember(): closes the naive-genesis-on-non-empty-store trap ------------

    #[test]
    fn remember_on_an_empty_store_chains_onto_genesis() {
        let path = unique_test_path("remember-empty");
        let mut store = CapsuleStore::open(&path).expect("opens");
        let remembered = remember(&mut store, json!("first fact")).expect("remembers");
        assert_eq!(remembered.index, 0);
        assert_eq!(store.capsules()[0].prev_hash, ll_core::genesis_hash());
        cleanup(&path);
    }

    #[test]
    fn remember_on_a_non_empty_store_chains_onto_the_real_tip_not_genesis() {
        let (mut store, path) = store_with("remember-non-empty", &[json!("first fact")]);
        let tip_before = store.expected_next_prev_hash();
        let remembered = remember(&mut store, json!("second fact")).expect("remembers");
        assert_eq!(remembered.index, 1);
        assert_eq!(store.capsules()[1].prev_hash, tip_before);
        assert_ne!(
            store.capsules()[1].prev_hash,
            ll_core::genesis_hash(),
            "the whole point: remember must NOT naively chain onto genesis a second time"
        );
        cleanup(&path);
    }

    #[test]
    fn a_naive_genesis_call_on_a_non_empty_store_would_have_failed_with_chain_mismatch() {
        // Demonstrates the trap `remember` closes: calling `Capsule::genesis`
        // directly against a store that already has a tip produces a
        // `ChainMismatch` the naive caller would have to handle by hand.
        let (mut store, path) = store_with("remember-trap-demo", &[json!("first fact")]);
        let naive = Capsule::genesis(json!("oops")).expect("valid");
        assert!(store.admit(naive).is_err(), "naive genesis-on-non-empty-store must fail");
        cleanup(&path);
    }

    #[test]
    fn remember_persists_the_capsule_into_the_store() {
        let path = unique_test_path("remember-persists");
        let mut store = CapsuleStore::open(&path).expect("opens");
        remember(&mut store, json!("a fact")).expect("remembers");
        assert_eq!(store.len(), 1);
        cleanup(&path);
    }

    #[test]
    fn remember_returns_the_capsules_actual_content_hash() {
        let path = unique_test_path("remember-hash-matches");
        let mut store = CapsuleStore::open(&path).expect("opens");
        let remembered = remember(&mut store, json!("a fact")).expect("remembers");
        assert_eq!(remembered.content_hash, store.capsules()[0].content_hash);
        cleanup(&path);
    }

    #[test]
    fn remember_sequential_calls_keep_the_chain_verifiable() {
        let path = unique_test_path("remember-sequential");
        let mut store = CapsuleStore::open(&path).expect("opens");
        for i in 0..5 {
            remember(&mut store, json!(format!("fact {i}"))).expect("remembers");
        }
        assert_eq!(store.len(), 5);
        assert!(store.verify_chain().is_ok());
        cleanup(&path);
    }

    #[test]
    fn remember_rejects_null_content() {
        let path = unique_test_path("remember-null");
        let mut store = CapsuleStore::open(&path).expect("opens");
        let err = remember(&mut store, serde_json::Value::Null).expect_err("must fail");
        assert!(matches!(err, RecallError::Capsule(CapsuleError::EmptyContent)));
        cleanup(&path);
    }

    #[test]
    fn remember_rejection_does_not_mutate_the_store() {
        let path = unique_test_path("remember-null-no-mutate");
        let mut store = CapsuleStore::open(&path).expect("opens");
        let _ = remember(&mut store, serde_json::Value::Null);
        assert!(store.is_empty());
        cleanup(&path);
    }

    #[test]
    fn remember_survives_a_fresh_reopen() {
        let path = unique_test_path("remember-restart-survives");
        {
            let mut store = CapsuleStore::open(&path).expect("opens");
            remember(&mut store, json!("durable fact")).expect("remembers");
        }
        let reopened = CapsuleStore::open(&path).expect("reopens");
        assert_eq!(reopened.len(), 1);
        assert!(reopened.verify_chain().is_ok());
        cleanup(&path);
    }

    #[test]
    fn remember_can_be_found_by_a_subsequent_recall() {
        let path = unique_test_path("remember-then-recall");
        let mut store = CapsuleStore::open(&path).expect("opens");
        remember(&mut store, json!("gate is green")).expect("remembers");
        let hits = recall(&store, "green", 10);
        assert_eq!(hits.len(), 1);
        cleanup(&path);
    }

    #[test]
    fn recall_error_capsule_variant_displays_the_inner_error() {
        let err = RecallError::Capsule(CapsuleError::EmptyContent);
        assert!(err.to_string().contains("remember"));
    }

    #[test]
    fn recall_error_variants_are_equality_comparable() {
        let a = RecallError::Capsule(CapsuleError::EmptyContent);
        let b = RecallError::Capsule(CapsuleError::EmptyContent);
        assert_eq!(a, b);
    }

    #[test]
    fn remembered_capsule_is_clonable_and_debug_formattable() {
        let value = RememberedCapsule {
            index: 3,
            content_hash: "a".repeat(64),
        };
        let cloned = value.clone();
        assert_eq!(cloned, value);
        assert!(format!("{value:?}").contains("RememberedCapsule"));
    }
}
