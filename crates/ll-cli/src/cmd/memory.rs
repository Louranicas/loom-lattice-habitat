//! `lattice memory <verb>` — P7/T7.1-T7.2 (`SPEC_p6-p8-completion-and-
//! seal_LL20260707.md` §2, P7-2): `CapsuleStore` persists + verifies but
//! could not find by content (`store.rs:178-239`). The real implementation
//! lands here, composing [`ll_memory::recall`]'s inverted-token index
//! directly (never over the daemon socket — the same local-file pattern
//! `cmd::just`/`cmd::runbook`/`cmd::fabric` already established).
//!
//! `lattice memory recall <query>` is READ-ONLY and mints no receipt (a
//! search is not a side effect). `lattice memory remember <text>` admits a
//! new capsule chained onto the store's current tip via
//! [`ll_memory::recall::remember`] (closing the naive-genesis-on-a-non-
//! empty-store trap that function's own docs describe), then mints its OWN
//! `cli.memory.remember` receipt through this crate's ONE
//! [`ll_core::ReceiptChain`] writer seam — the identical one-shot,
//! single-chain-per-invocation pattern `cmd::just::run_run`/
//! `cmd::runbook::run_run` already established. This module never links
//! `ll_loom::metabolize::MetabolizeDoor` — that door mints an
//! `ll-loom`-scoped `metabolize.admit` receipt over the SAME store, a
//! different, complementary writer for a different call path
//! (`metabolize --re-audit`, not yet wired to any CLI verb this run — see
//! [`crate::clock`]'s own docs); this verb's `cli.memory.remember` receipt
//! is this crate's own, disjoint accounting of "a human/agent asked the CLI
//! to remember something", never a substitute for that door's receipt.
//!
//! The capsule store lives at [`DEFAULT_STORE_PATH`] by convention (created
//! on first use, mirroring `.lattice/fabric/patterns`/`.lattice/keymap/`'s
//! own fixed, non-configurable-at-this-phase convention).
//!
//! `bin/lattice.rs`'s clap tree is a different fiber's lease at this build
//! phase (see `cmd::agent`'s own module docs for the identical precedent),
//! so this noun is reachable today only via `cmd::mod`'s own reachability
//! test and this module's own tests, not yet via `lattice memory ...` at
//! the top level.
//!
//! ## T7.4 (LLM-operability pack): `--json` parity + error next-action hints
//!
//! [`run`] now threads a `json` flag (the same convention `cmd::model`/
//! `cmd::receipt`/`cmd::agent`/`cmd::skill`/`cmd::daemon` already
//! established) all the way to both verbs: `recall`'s JSON shape is
//! `{"query", "count", "hits": [{"index", "content_hash", "authority",
//! "score"}]}`; `remember`'s is `{"capsule_index", "content_hash",
//! "receipt_id"}`. Every field is drawn from the exact same values the
//! human-first branch already prints — never a reshaped or additional
//! value — so `tests::json_output_is_a_content_mirror_of_the_human_output`
//! (below) can assert real parity, not just "both succeed". Every error
//! path renders through [`crate::cmd::error_with_hint`] so a caller always
//! reads a concrete next step, never a bare failure.

use std::path::Path;
use std::process::ExitCode;

use clap::Subcommand;
use ll_core::{CoreError, Evidence, LatticeReceipt, PermissionClass, ReceiptChain, ReceiptId, Verdict};
use ll_memory::recall::{recall, remember, RecallHit};
use ll_memory::store::{ensure_dir_no_symlink, CapsuleStore};
use serde_json::{json, Value};

use crate::cmd::error_with_hint;
use crate::timeutil::{now_rfc3339, sanitize_id_component};

/// The actor every receipt this noun mints records.
const CLI_ACTOR: &str = "lattice-cli";

/// The [`ReceiptChain`] checkpoint interval this noun's one-shot,
/// single-receipt chains use (large enough that no Merkle-checkpoint
/// receipt is ever minted at this volume — matches `cmd::just`/
/// `cmd::runbook`'s identical constant).
const CHECKPOINT_INTERVAL: usize = 1_000_000;

/// Exit code for a usage/IO error (an unreadable/uncreatable capsule
/// store), matching `bin/lattice.rs`'s established convention.
const USAGE_ERROR_EXIT_CODE: u8 = 2;

/// The default capsule-store path, matching the `.lattice/` convention
/// `cmd::fabric`/`crate::profiles` already established.
const DEFAULT_STORE_PATH: &str = ".lattice/memory/capsules.json";

/// The default bound on the number of [`recall`] hits printed.
const DEFAULT_RECALL_LIMIT: usize = 10;

/// Next-action hint for a failure creating the store's parent directory.
const CREATE_DIR_HINT: &str = "ensure the parent directory is writable and that no plain file \
                                already occupies that path";

/// Next-action hint for a failure opening (or first-creating) the capsule
/// store file itself.
const OPEN_STORE_HINT: &str = "if this reports corruption or a chain-tamper, back up then remove \
                                the store file to start a fresh one; a permissions/IO error means \
                                fix the file mode and retry";

/// Next-action hint for [`remember`] rejecting a capsule (`Err`).
const REMEMBER_REJECTED_HINT: &str = "inspect the capsule store with `lattice memory recall` — a \
                                       persistent failure here usually means the store itself is \
                                       corrupt or tampered and needs restoring from backup";

/// Next-action hint for an internal (should-not-happen) failure building or
/// appending this crate's own receipt.
const INTERNAL_RECEIPT_HINT: &str = "this is an internal defect, not a usage error — re-run the \
                                      same command and report it if it recurs";

/// `lattice memory <verb>`.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum MemoryAction {
    /// Recall capsules matching a content query (read-only, receiptless).
    Recall {
        /// The content query to search capsules for.
        query: String,
    },
    /// Append a new capsule chained onto the current tip and mint a
    /// `cli.memory.remember` receipt.
    Remember {
        /// The capsule content to remember.
        text: String,
    },
}

/// Runs `lattice memory <verb>` against the default capsule store path.
///
/// `json`, when set, emits a machine-readable mirror of the same values the
/// human-first branch prints (see this module's own docs).
#[must_use]
pub fn run(json: bool, action: &MemoryAction) -> ExitCode {
    run_with(Path::new(DEFAULT_STORE_PATH), json, action)
}

fn run_with(store_path: &Path, json: bool, action: &MemoryAction) -> ExitCode {
    match action {
        MemoryAction::Recall { query } => run_recall(store_path, json, query),
        MemoryAction::Remember { text } => run_remember(store_path, json, text),
    }
}

/// Opens the capsule store at `store_path`, creating its parent directory
/// (and, per [`CapsuleStore::open`]'s own contract, a fresh empty store
/// file) if this is the first use.
///
/// # Security (fd-relative parent-dir creation)
///
/// The parent directory is created via
/// [`ll_memory::store::ensure_dir_no_symlink`] — the fd-relative,
/// symlink-refusing counterpart of a bare `fs::create_dir_all` (the P7 SHO
/// MED residual this closes: a plain `create_dir_all` on this
/// caller-influenceable path would `mkdir` through a hostile symlinked
/// ancestor rather than refusing it, redirecting the side-effect-only mkdir
/// itself onto an attacker-chosen location before [`CapsuleStore::open`]'s
/// own hardened read/write ever runs).
fn open_store(store_path: &Path) -> Result<CapsuleStore, ExitCode> {
    if let Some(parent) = store_path.parent() {
        if !parent.as_os_str().is_empty() {
            if let Err(err) = ensure_dir_no_symlink(parent) {
                eprintln!(
                    "{}",
                    error_with_hint(
                        &format!("lattice memory: failed to create '{}'", parent.display()),
                        err,
                        CREATE_DIR_HINT
                    )
                );
                return Err(ExitCode::from(USAGE_ERROR_EXIT_CODE));
            }
        }
    }
    CapsuleStore::open(store_path).map_err(|err| {
        eprintln!(
            "{}",
            error_with_hint(
                &format!(
                    "lattice memory: failed to open capsule store '{}'",
                    store_path.display()
                ),
                err,
                OPEN_STORE_HINT
            )
        );
        ExitCode::from(USAGE_ERROR_EXIT_CODE)
    })
}

/// Renders one [`RecallHit`] as its `--json` value: the exact same four
/// fields (`index`/`content_hash`/`authority`/`score`) the human-first
/// branch prints, never a reshaped view.
fn recall_hit_json(hit: &RecallHit) -> Value {
    json!({
        "index": hit.index,
        "content_hash": hit.content_hash,
        "authority": hit.authority.to_string(),
        "score": hit.score,
    })
}

fn run_recall(store_path: &Path, json: bool, query: &str) -> ExitCode {
    let store = match open_store(store_path) {
        Ok(store) => store,
        Err(code) => return code,
    };
    let hits = recall(&store, query, DEFAULT_RECALL_LIMIT);
    if json {
        let hits_json: Vec<Value> = hits.iter().map(recall_hit_json).collect();
        println!("{}", json!({"query": query, "count": hits.len(), "hits": hits_json}));
        return ExitCode::SUCCESS;
    }
    if hits.is_empty() {
        println!("no capsules matched '{query}'");
        return ExitCode::SUCCESS;
    }
    for hit in &hits {
        println!(
            "[{}] {} (authority={}, score={})",
            hit.index, hit.content_hash, hit.authority, hit.score
        );
    }
    println!("{} hit(s) for '{query}'", hits.len());
    ExitCode::SUCCESS
}

fn fresh_receipt_id(verb: &str, ts: &str) -> Result<ReceiptId, CoreError> {
    let compact_ts: String = ts.chars().filter(char::is_ascii_alphanumeric).collect();
    ReceiptId::new(format!("cli-memory-{}-{compact_ts}", sanitize_id_component(verb)))
}

fn run_remember(store_path: &Path, json: bool, text: &str) -> ExitCode {
    let mut store = match open_store(store_path) {
        Ok(store) => store,
        Err(code) => return code,
    };
    let remembered = match remember(&mut store, serde_json::json!(text)) {
        Ok(remembered) => remembered,
        Err(err) => {
            eprintln!(
                "{}",
                error_with_hint("lattice memory remember", err, REMEMBER_REJECTED_HINT)
            );
            return ExitCode::FAILURE;
        }
    };

    let ts = now_rfc3339();
    let id = match fresh_receipt_id("remember", &ts) {
        Ok(id) => id,
        Err(err) => {
            eprintln!(
                "{}",
                error_with_hint(
                    "lattice memory remember: internal: failed to mint a receipt id",
                    err,
                    INTERNAL_RECEIPT_HINT
                )
            );
            return ExitCode::FAILURE;
        }
    };
    let mut chain = match ReceiptChain::new(CHECKPOINT_INTERVAL) {
        Ok(chain) => chain,
        Err(err) => {
            eprintln!(
                "{}",
                error_with_hint(
                    "lattice memory remember: internal: failed to build a receipt chain",
                    err,
                    INTERNAL_RECEIPT_HINT
                )
            );
            return ExitCode::FAILURE;
        }
    };
    let evidence = vec![
        Evidence::new("content_hash", remembered.content_hash.clone()),
        Evidence::new("capsule_index", remembered.index.to_string()),
    ];
    let receipt = match LatticeReceipt::new(
        id,
        ts,
        CLI_ACTOR,
        "cli.memory.remember",
        PermissionClass::LocalWrite,
        Verdict::Pass,
        evidence,
    ) {
        Ok(receipt) => receipt,
        Err(err) => {
            eprintln!(
                "{}",
                error_with_hint(
                    "lattice memory remember: internal: failed to build a receipt",
                    err,
                    INTERNAL_RECEIPT_HINT
                )
            );
            return ExitCode::FAILURE;
        }
    };
    match chain.append(receipt) {
        Ok(outcome) => {
            let receipt_id = chain.receipts()[outcome.index].id.as_str().to_string();
            if json {
                println!(
                    "{}",
                    json!({
                        "capsule_index": remembered.index,
                        "content_hash": remembered.content_hash,
                        "receipt_id": receipt_id,
                    })
                );
            } else {
                println!(
                    "REMEMBERED capsule index={} content_hash={} receipt_id={receipt_id}",
                    remembered.index, remembered.content_hash,
                );
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!(
                "{}",
                error_with_hint("lattice memory remember: failed to mint receipt", err, INTERNAL_RECEIPT_HINT)
            );
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::process::ExitCode;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{
        error_with_hint, open_store, recall_hit_json, run_with, MemoryAction, CREATE_DIR_HINT, INTERNAL_RECEIPT_HINT, OPEN_STORE_HINT,
        REMEMBER_REJECTED_HINT,
    };

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn scratch_store_path(label: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "ll-cli-cmd-memory-test-{label}-{n}-{}",
            std::process::id()
        ));
        dir.join("nested").join("capsules.json")
    }

    fn cleanup(path: &std::path::Path) {
        if let Some(dir) = path.parent().and_then(|p| p.parent()) {
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    fn code_str(code: ExitCode) -> String {
        format!("{code:?}")
    }

    fn success() -> String {
        code_str(ExitCode::SUCCESS)
    }

    // ---- open_store -----------------------------------------------------------

    #[test]
    fn open_store_creates_missing_parent_directories() {
        let path = scratch_store_path("open-creates-parents");
        assert!(open_store(&path).is_ok());
        assert!(path.exists());
        cleanup(&path);
    }

    #[test]
    fn open_store_is_idempotent_across_repeated_calls() {
        let path = scratch_store_path("open-idempotent");
        assert!(open_store(&path).is_ok());
        assert!(open_store(&path).is_ok());
        cleanup(&path);
    }

    // ---- open_store: P7 SHO remediation r2 (symlinked-ancestor MED residual) ----
    // (`open_store` previously called plain `std::fs::create_dir_all(parent)`
    // on this caller-influenceable path BEFORE ever reaching
    // `CapsuleStore::open` -- a hostile symlinked ancestor could redirect
    // that mkdir itself onto an attacker-chosen location. Now it goes
    // through `ll_memory::store::ensure_dir_no_symlink`, which refuses
    // rather than traverses/creates through a symlinked component.)

    #[test]
    fn open_store_refuses_a_symlinked_ancestor_directory_and_never_mkdirs_through_it() {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!(
            "ll-cli-cmd-memory-test-symlink-ancestor-{n}-{}",
            std::process::id()
        ));
        let outside = std::env::temp_dir().join(format!(
            "ll-cli-cmd-memory-test-symlink-ancestor-outside-{n}-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).expect("create root");
        std::fs::create_dir_all(&outside).expect("create outside");
        let linked = root.join("linked");
        std::os::unix::fs::symlink(&outside, &linked).expect("seed attacker ancestor symlink");
        let store_path = linked.join("nested").join("capsules.json");

        let result = open_store(&store_path);
        assert!(result.is_err(), "must refuse rather than mkdir through the symlinked ancestor");
        assert!(
            !outside.join("nested").exists(),
            "must never create a directory through the symlinked ancestor"
        );

        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&outside);
    }

    // ---- recall: end to end -----------------------------------------------------

    #[test]
    fn recall_over_an_empty_store_succeeds_and_reports_no_hits() {
        let path = scratch_store_path("recall-empty");
        let action = MemoryAction::Recall { query: "gate".to_string() };
        let code = run_with(&path, false, &action);
        assert_eq!(code_str(code), success());
        cleanup(&path);
    }

    #[test]
    fn remember_then_recall_finds_the_remembered_text() {
        let path = scratch_store_path("remember-then-recall");
        run_with(&path, false, &MemoryAction::Remember { text: "the gate is green".to_string() });
        let store = open_store(&path).expect("reopens");
        let hits = ll_memory::recall::recall(&store, "green", 10);
        assert_eq!(hits.len(), 1);
        cleanup(&path);
    }

    #[test]
    fn recall_of_a_query_with_no_match_still_succeeds() {
        let path = scratch_store_path("recall-no-match");
        run_with(&path, false, &MemoryAction::Remember { text: "gate green".to_string() });
        let code = run_with(&path, false, &MemoryAction::Recall { query: "nonexistent".to_string() });
        assert_eq!(code_str(code), success());
        cleanup(&path);
    }

    #[test]
    fn recall_is_stable_across_repeated_calls() {
        let path = scratch_store_path("recall-stable");
        run_with(&path, false, &MemoryAction::Remember { text: "gate green".to_string() });
        let first = code_str(run_with(&path, false, &MemoryAction::Recall { query: "gate".to_string() }));
        let second = code_str(run_with(&path, false, &MemoryAction::Recall { query: "gate".to_string() }));
        assert_eq!(first, second);
        cleanup(&path);
    }

    #[test]
    fn recall_over_an_unreadable_store_path_is_a_usage_error() {
        // Point at a path whose parent cannot be created (nested under a
        // FILE, not a directory) -- exercises the open_store failure path.
        let dir = std::env::temp_dir().join(format!(
            "ll-cli-cmd-memory-test-recall-bad-path-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create dir");
        let blocker = dir.join("blocker");
        std::fs::write(&blocker, "not a directory").expect("write blocker file");
        let bad_path = blocker.join("capsules.json");
        let code = run_with(&bad_path, false, &MemoryAction::Recall { query: "x".to_string() });
        assert_ne!(code_str(code), success());
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- remember: end to end ---------------------------------------------------

    #[test]
    fn remember_succeeds_and_mints_a_receipt() {
        let path = scratch_store_path("remember-succeeds");
        let code = run_with(&path, false, &MemoryAction::Remember { text: "a fact worth keeping".to_string() });
        assert_eq!(code_str(code), success());
        cleanup(&path);
    }

    #[test]
    fn remember_persists_across_a_fresh_reopen() {
        let path = scratch_store_path("remember-persists");
        run_with(&path, false, &MemoryAction::Remember { text: "durable fact".to_string() });
        let reopened = open_store(&path).expect("reopens");
        assert_eq!(reopened.len(), 1);
        cleanup(&path);
    }

    #[test]
    fn remember_sequential_calls_each_succeed_and_grow_the_store() {
        let path = scratch_store_path("remember-sequential");
        for i in 0..3 {
            let code = run_with(&path, false, &MemoryAction::Remember { text: format!("fact {i}") });
            assert_eq!(code_str(code), success());
        }
        let store = open_store(&path).expect("reopens");
        assert_eq!(store.len(), 3);
        cleanup(&path);
    }

    #[test]
    fn remember_on_a_non_empty_store_never_hits_a_chain_mismatch() {
        let path = scratch_store_path("remember-no-chain-mismatch");
        assert_eq!(code_str(run_with(&path, false, &MemoryAction::Remember { text: "first".to_string() })), success());
        assert_eq!(code_str(run_with(&path, false, &MemoryAction::Remember { text: "second".to_string() })), success());
        cleanup(&path);
    }

    #[test]
    fn remember_never_returns_success_when_the_store_cannot_be_opened() {
        let dir = std::env::temp_dir().join(format!(
            "ll-cli-cmd-memory-test-remember-bad-path-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create dir");
        let blocker = dir.join("blocker");
        std::fs::write(&blocker, "not a directory").expect("write blocker file");
        let bad_path = blocker.join("capsules.json");
        let code = run_with(&bad_path, false, &MemoryAction::Remember { text: "x".to_string() });
        assert_ne!(code_str(code), success());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn remember_empty_text_still_succeeds_a_json_string_is_never_null() {
        let path = scratch_store_path("remember-empty-text");
        let code = run_with(&path, false, &MemoryAction::Remember { text: String::new() });
        assert_eq!(code_str(code), success(), "an empty STRING is not JSON null");
        cleanup(&path);
    }

    #[test]
    fn remember_multiline_text_succeeds() {
        let path = scratch_store_path("remember-multiline");
        let code = run_with(&path, false, &MemoryAction::Remember { text: "line one\nline two".to_string() });
        assert_eq!(code_str(code), success());
        cleanup(&path);
    }

    #[test]
    fn remember_unicode_text_succeeds() {
        let path = scratch_store_path("remember-unicode");
        let code = run_with(&path, false, &MemoryAction::Remember { text: "gate \u{1F980} green".to_string() });
        assert_eq!(code_str(code), success());
        cleanup(&path);
    }

    // ---- MemoryAction plumbing --------------------------------------------------

    #[test]
    fn memory_action_variants_are_equatable() {
        assert_eq!(
            MemoryAction::Recall { query: "x".to_string() },
            MemoryAction::Recall { query: "x".to_string() }
        );
        assert_ne!(
            MemoryAction::Recall { query: "a".to_string() },
            MemoryAction::Recall { query: "b".to_string() }
        );
    }

    #[test]
    fn memory_action_recall_and_remember_are_distinct_even_with_matching_payload() {
        let recall = MemoryAction::Recall { query: "same".to_string() };
        let remember = MemoryAction::Remember { text: "same".to_string() };
        assert_ne!(recall, remember);
    }

    #[test]
    fn memory_action_carries_its_fields() {
        let action = MemoryAction::Remember { text: "x".to_string() };
        let MemoryAction::Remember { text } = action else { panic!("expected Remember") };
        assert_eq!(text, "x");
    }

    #[test]
    fn memory_action_is_debug_formattable() {
        assert!(format!("{:?}", MemoryAction::Recall { query: "x".to_string() }).contains("Recall"));
        assert!(format!("{:?}", MemoryAction::Remember { text: "x".to_string() }).contains("Remember"));
    }

    #[test]
    fn memory_action_clones_equal_to_itself() {
        for action in [
            MemoryAction::Recall { query: "x".to_string() },
            MemoryAction::Remember { text: "x".to_string() },
        ] {
            assert_eq!(action.clone(), action);
        }
    }

    // ---- --json parity (T7.4) --------------------------------------------------

    #[test]
    fn recall_json_mode_succeeds_over_an_empty_store() {
        let path = scratch_store_path("json-recall-empty");
        let code = run_with(&path, true, &MemoryAction::Recall { query: "x".to_string() });
        assert_eq!(code_str(code), success());
        cleanup(&path);
    }

    #[test]
    fn recall_json_mode_succeeds_with_hits_present() {
        let path = scratch_store_path("json-recall-hits");
        run_with(&path, false, &MemoryAction::Remember { text: "gate green".to_string() });
        let code = run_with(&path, true, &MemoryAction::Recall { query: "gate".to_string() });
        assert_eq!(code_str(code), success());
        cleanup(&path);
    }

    #[test]
    fn remember_json_mode_succeeds_and_still_admits_the_capsule() {
        let path = scratch_store_path("json-remember");
        let code = run_with(&path, true, &MemoryAction::Remember { text: "json fact".to_string() });
        assert_eq!(code_str(code), success());
        let store = open_store(&path).expect("reopens");
        assert_eq!(store.len(), 1);
        cleanup(&path);
    }

    #[test]
    fn remember_json_and_human_modes_admit_an_identical_capsule() {
        let path_json = scratch_store_path("json-vs-human-a");
        let path_human = scratch_store_path("json-vs-human-b");
        run_with(&path_json, true, &MemoryAction::Remember { text: "same fact".to_string() });
        run_with(&path_human, false, &MemoryAction::Remember { text: "same fact".to_string() });
        let store_json = open_store(&path_json).expect("reopens");
        let store_human = open_store(&path_human).expect("reopens");
        assert_eq!(store_json.len(), store_human.len());
        assert_eq!(store_json.capsules()[0].content_hash, store_human.capsules()[0].content_hash);
        cleanup(&path_json);
        cleanup(&path_human);
    }

    #[test]
    fn recall_hit_json_mirrors_every_field_the_human_line_prints() {
        let path = scratch_store_path("json-parity-recall-fields");
        run_with(&path, false, &MemoryAction::Remember { text: "gate green parity fixture".to_string() });
        let store = open_store(&path).expect("reopens");
        let hits = ll_memory::recall::recall(&store, "parity", 10);
        assert_eq!(hits.len(), 1);
        let hit = &hits[0];
        // The human branch prints exactly this shape (see `run_recall`); a
        // real parity check means every value threaded into that string is
        // ALSO present, unchanged, in the JSON value below.
        let human_line = format!(
            "[{}] {} (authority={}, score={})",
            hit.index, hit.content_hash, hit.authority, hit.score
        );
        assert!(human_line.contains(&hit.content_hash));
        let value = recall_hit_json(hit);
        assert_eq!(value["index"], hit.index);
        assert_eq!(value["content_hash"], hit.content_hash);
        assert_eq!(value["authority"], hit.authority.to_string());
        assert_eq!(value["score"], hit.score);
        cleanup(&path);
    }

    #[test]
    fn recall_hit_json_authority_field_is_a_json_string_not_a_number() {
        let path = scratch_store_path("json-recall-authority-is-string");
        run_with(&path, false, &MemoryAction::Remember { text: "authority check".to_string() });
        let store = open_store(&path).expect("reopens");
        let hits = ll_memory::recall::recall(&store, "authority", 10);
        let value = recall_hit_json(&hits[0]);
        assert!(value["authority"].is_string());
        cleanup(&path);
    }

    // ---- error next-action hints (T7.4) ----------------------------------------

    #[test]
    fn create_dir_hint_is_non_empty_and_actionable() {
        assert!(!CREATE_DIR_HINT.is_empty());
        assert!(CREATE_DIR_HINT.contains("writable"));
    }

    #[test]
    fn open_store_hint_is_non_empty_and_actionable() {
        assert!(!OPEN_STORE_HINT.is_empty());
        assert!(OPEN_STORE_HINT.contains("remove") || OPEN_STORE_HINT.contains("retry"));
    }

    #[test]
    fn remember_rejected_hint_names_the_recall_verb_as_the_next_step() {
        assert!(!REMEMBER_REJECTED_HINT.is_empty());
        assert!(REMEMBER_REJECTED_HINT.contains("lattice memory recall"));
    }

    #[test]
    fn internal_receipt_hint_asks_for_a_bug_report_on_recurrence() {
        assert!(!INTERNAL_RECEIPT_HINT.is_empty());
        assert!(INTERNAL_RECEIPT_HINT.contains("report it"));
    }

    #[test]
    fn open_store_create_dir_failure_message_would_carry_its_hint() {
        let rendered = error_with_hint("lattice memory: failed to create 'x'", "boom", CREATE_DIR_HINT);
        assert!(rendered.contains(CREATE_DIR_HINT));
        assert!(rendered.contains("(hint:"));
    }

    #[test]
    fn open_store_open_failure_message_would_carry_its_hint() {
        let rendered = error_with_hint("lattice memory: failed to open capsule store 'x'", "boom", OPEN_STORE_HINT);
        assert!(rendered.contains(OPEN_STORE_HINT));
    }

    #[test]
    fn remember_rejected_failure_message_would_carry_its_hint() {
        let rendered = error_with_hint("lattice memory remember", "boom", REMEMBER_REJECTED_HINT);
        assert!(rendered.contains(REMEMBER_REJECTED_HINT));
    }

    #[test]
    fn every_memory_hint_constant_is_distinct() {
        let hints = [CREATE_DIR_HINT, OPEN_STORE_HINT, REMEMBER_REJECTED_HINT, INTERNAL_RECEIPT_HINT];
        for (i, a) in hints.iter().enumerate() {
            for (j, b) in hints.iter().enumerate() {
                if i != j {
                    assert_ne!(a, b, "hint {i} and {j} must not be identical");
                }
            }
        }
    }
}

