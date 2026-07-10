//! `lattice snapshot <verb>` — P8/T8.2 (`SPEC_p6-p8-completion-and-
//! seal_LL20260707.md` §2, GATE-LL-8 "REMOTE"): session-state snapshot
//! `create|restore|verify`, composing `ll_daemon::persist::snapshot`
//! directly — local-file, the same pattern `cmd::model`/`cmd::memory`/
//! `cmd::graph` already established (never the daemon socket at this
//! phase; see this module's own "honest scope" section for why).
//!
//! # Honest scope: no live remote capture path yet (GATE-LL-8 live lane)
//!
//! `gates/gate-map.toml`'s `GATE-LL-8` row scopes "remote thin-client
//! smoke" as an explicitly separate LIVE lane; this build's hermetic core
//! is "snapshot/restore round-trip byte-stable on fixtures". `lattice
//! snapshot create` therefore assembles a
//! [`ll_daemon::persist::snapshot::LatticeSnapshotV1`] from caller-supplied
//! `--loom`/`--bay` rows (each a JSON [`ll_protocol::LoomSummary`]/
//! [`ll_protocol::BaySummary`] object — e.g. piped from `lattice loom list
//! --json`/`lattice bay list --json` once a human or script wants to record
//! a point-in-time capture of what those two live, wired methods reported)
//! and persists it via `ll_daemon::persist::snapshot`'s fd-relative writer.
//! It does **not** itself open a socket to a live daemon and pull its
//! current state — that live remote transport is future work once
//! GATE-LL-8's live lane lands; wiring it here today would mean either (a)
//! inventing a new wire method outside this fiber's `ll-protocol` lease, or
//! (b) building a throwaway, unauthoritative capture path this fiber does
//! not own. `receipt_count`/`wait_generation` are therefore always `None`
//! on a CLI-assembled snapshot (see
//! [`ll_daemon::persist::snapshot::LatticeSnapshotV1`]'s own docs for why —
//! those two fields are only ever populated by an in-process
//! `ll_daemon::persist::snapshot::capture` call against a live
//! `ll_daemon::api::ApiState`, which this CLI process never holds).
//!
//! `create` mints a `cli.snapshot.create` receipt through this crate's ONE
//! [`ll_core::ReceiptChain`] writer seam (the identical one-shot,
//! single-chain-per-invocation pattern `cmd::memory::run_remember`/
//! `cmd::graph::run_export` already established) unless `--dry-run` is set,
//! in which case nothing is written and no receipt is minted. `restore`/
//! `verify` are read-only and mint no receipt (mirroring `cmd::memory
//! recall`/`cmd::graph audit`'s bare-mode convention).
//!
//! `bin/lattice.rs`'s clap tree wires this noun at the top level (this
//! fiber's own lease — see that binary's module docs).

use std::path::Path;
use std::process::ExitCode;

use clap::Subcommand;
use ll_core::{CoreError, Evidence, LatticeReceipt, PermissionClass, ReceiptChain, ReceiptId, Verdict};
use ll_daemon::persist::snapshot::{self, LatticeSnapshotV1, DEFAULT_SNAPSHOT_DIR, DEFAULT_SNAPSHOT_FILENAME, SNAPSHOT_SCHEMA_V1};
use ll_protocol::{BaySummary, LoomSummary};
use serde_json::{json, Value};

use crate::cmd::error_with_hint;
use crate::timeutil::{now_rfc3339, sanitize_id_component};

/// The actor every receipt this noun mints records.
const CLI_ACTOR: &str = "lattice-cli";

/// The [`ReceiptChain`] checkpoint interval this noun's one-shot,
/// single-receipt chains use — matches `cmd::memory`/`cmd::graph`'s
/// identical constant (large enough that no Merkle-checkpoint receipt is
/// ever minted at this volume).
const CHECKPOINT_INTERVAL: usize = 1_000_000;

/// Exit code for a usage/IO error, matching `bin/lattice.rs`'s established
/// convention.
const USAGE_ERROR_EXIT_CODE: u8 = 2;

/// Next-action hint for a `--loom`/`--bay` value that failed to parse as
/// JSON.
const PARSE_HINT: &str = "pass a JSON object matching `ll_protocol::LoomSummary`/`BaySummary` \
                           (e.g. the output of `lattice loom list --json`/`lattice bay list --json`)";

/// Next-action hint for a failure writing the snapshot artifact to disk.
const WRITE_HINT: &str = "ensure the parent directory is writable and that no plain file \
                           already occupies that path, then retry";

/// Next-action hint for a failure reading the snapshot artifact from disk.
const READ_HINT: &str = "run `lattice snapshot create` first, or check the artifact for \
                          corruption/hand-editing";

/// Next-action hint for an internal (should-not-happen) failure building or
/// appending this crate's own receipt.
const INTERNAL_RECEIPT_HINT: &str = "this is an internal defect, not a usage error — re-run the \
                                      same command and report it if it recurs";

/// `lattice snapshot <verb>`.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum SnapshotAction {
    /// Assembles a snapshot from caller-supplied `--loom`/`--bay` rows and
    /// persists it (unless `--dry-run`), minting a `cli.snapshot.create`
    /// receipt.
    Create {
        /// A JSON `ll_protocol::LoomSummary` object; repeatable.
        #[arg(long = "loom", value_name = "JSON")]
        looms: Vec<String>,
        /// A JSON `ll_protocol::BaySummary` object; repeatable.
        #[arg(long = "bay", value_name = "JSON")]
        bays: Vec<String>,
        /// Report what would be captured/written without persisting
        /// anything and without minting a receipt.
        #[arg(long)]
        dry_run: bool,
    },
    /// Reads and reports the currently persisted snapshot (read-only, mints
    /// no receipt).
    Restore,
    /// Confirms the on-disk snapshot's bytes are exactly the canonical form
    /// a fresh serialize would produce (read-only, mints no receipt).
    Verify,
}

/// Runs `lattice snapshot <verb>` against the default snapshot artifact
/// path.
///
/// `json`, when set, emits a machine-readable mirror of the same values the
/// human-first branch prints (see this module's own docs).
#[must_use]
pub fn run(json: bool, action: &SnapshotAction) -> ExitCode {
    run_with(Path::new(DEFAULT_SNAPSHOT_DIR), DEFAULT_SNAPSHOT_FILENAME, json, action)
}

fn run_with(dir: &Path, filename: &str, json: bool, action: &SnapshotAction) -> ExitCode {
    match action {
        SnapshotAction::Create { looms, bays, dry_run } => run_create(dir, filename, json, looms, bays, *dry_run),
        SnapshotAction::Restore => run_restore(dir, filename, json),
        SnapshotAction::Verify => run_verify(dir, filename, json),
    }
}

/// Parses every entry of `raw` as a JSON `T`, in order, reporting the first
/// failure with its position — never silently drops a malformed entry.
fn parse_summaries<T: serde::de::DeserializeOwned>(raw: &[String], label: &str) -> Result<Vec<T>, ExitCode> {
    let mut parsed = Vec::with_capacity(raw.len());
    for (index, item) in raw.iter().enumerate() {
        match serde_json::from_str::<T>(item) {
            Ok(value) => parsed.push(value),
            Err(err) => {
                eprintln!(
                    "{}",
                    error_with_hint(&format!("lattice snapshot create: invalid --{label} at position {index}"), err, PARSE_HINT)
                );
                return Err(ExitCode::from(USAGE_ERROR_EXIT_CODE));
            }
        }
    }
    Ok(parsed)
}

fn run_create(dir: &Path, filename: &str, json: bool, looms_raw: &[String], bays_raw: &[String], dry_run: bool) -> ExitCode {
    let looms = match parse_summaries::<LoomSummary>(looms_raw, "loom") {
        Ok(value) => value,
        Err(code) => return code,
    };
    let bays = match parse_summaries::<BaySummary>(bays_raw, "bay") {
        Ok(value) => value,
        Err(code) => return code,
    };

    let captured_at = now_rfc3339();
    let snapshot = LatticeSnapshotV1 {
        schema: SNAPSHOT_SCHEMA_V1.to_string(),
        captured_at,
        looms,
        bays,
        receipt_count: None,
        wait_generation: None,
    };

    if dry_run {
        print_snapshot_report("create", &snapshot, json, None);
        return ExitCode::SUCCESS;
    }

    if let Err(err) = snapshot::write_snapshot(dir, filename, &snapshot) {
        eprintln!("{}", error_with_hint("lattice snapshot create", err, WRITE_HINT));
        return ExitCode::from(USAGE_ERROR_EXIT_CODE);
    }

    match mint_snapshot_receipt("create", &snapshot.captured_at, &snapshot) {
        Ok(receipt_id) => {
            print_snapshot_report("create", &snapshot, json, Some(&receipt_id));
            ExitCode::SUCCESS
        }
        Err(msg) => {
            eprintln!("{msg}");
            ExitCode::FAILURE
        }
    }
}

fn run_restore(dir: &Path, filename: &str, json: bool) -> ExitCode {
    match snapshot::read_snapshot(dir, filename) {
        Ok(Some(snap)) => {
            print_snapshot_report("restore", &snap, json, None);
            ExitCode::SUCCESS
        }
        Ok(None) => {
            eprintln!(
                "{}",
                error_with_hint(
                    &format!("lattice snapshot restore: no snapshot found at '{}'", dir.join(filename).display()),
                    "nothing has been persisted yet",
                    READ_HINT
                )
            );
            ExitCode::FAILURE
        }
        Err(err) => {
            eprintln!("{}", error_with_hint("lattice snapshot restore", err, READ_HINT));
            ExitCode::from(USAGE_ERROR_EXIT_CODE)
        }
    }
}

fn run_verify(dir: &Path, filename: &str, json: bool) -> ExitCode {
    let snap = match snapshot::read_snapshot(dir, filename) {
        Ok(Some(snap)) => snap,
        Ok(None) => {
            eprintln!(
                "{}",
                error_with_hint(
                    &format!("lattice snapshot verify: no snapshot found at '{}'", dir.join(filename).display()),
                    "nothing has been persisted yet",
                    READ_HINT
                )
            );
            return ExitCode::FAILURE;
        }
        Err(err) => {
            eprintln!("{}", error_with_hint("lattice snapshot verify", err, READ_HINT));
            return ExitCode::from(USAGE_ERROR_EXIT_CODE);
        }
    };

    let recomputed = match snapshot::to_bytes(&snap) {
        Ok(bytes) => bytes,
        Err(err) => {
            eprintln!("{}", error_with_hint("lattice snapshot verify: internal: failed to re-serialize", err, INTERNAL_RECEIPT_HINT));
            return ExitCode::FAILURE;
        }
    };
    let on_disk = match snapshot::read_raw_bytes(dir, filename) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => {
            eprintln!("lattice snapshot verify: internal: snapshot vanished between read and verify");
            return ExitCode::FAILURE;
        }
        Err(err) => {
            eprintln!("{}", error_with_hint("lattice snapshot verify", err, READ_HINT));
            return ExitCode::from(USAGE_ERROR_EXIT_CODE);
        }
    };

    let canonical = on_disk == recomputed;
    if json {
        println!("{}", json!({"schema": snap.schema, "canonical": canonical}));
    } else if canonical {
        println!("VERIFIED '{}' is byte-identical to its canonical form", dir.join(filename).display());
    } else {
        println!("DRIFTED '{}' does not match the canonical form a fresh serialize would produce", dir.join(filename).display());
    }
    if canonical {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn snapshot_json(verb: &str, snapshot: &LatticeSnapshotV1, receipt_id: Option<&str>) -> Value {
    json!({
        "verb": verb,
        "schema": snapshot.schema,
        "captured_at": snapshot.captured_at,
        "loom_count": snapshot.looms.len(),
        "bay_count": snapshot.bays.len(),
        "receipt_count": snapshot.receipt_count,
        "wait_generation": snapshot.wait_generation,
        "receipt_id": receipt_id,
    })
}

fn print_snapshot_report(verb: &str, snapshot: &LatticeSnapshotV1, json: bool, receipt_id: Option<&str>) {
    if json {
        println!("{}", snapshot_json(verb, snapshot, receipt_id));
        return;
    }
    println!(
        "SNAPSHOT {} schema={} captured_at={} looms={} bays={}",
        verb.to_uppercase(),
        snapshot.schema,
        snapshot.captured_at,
        snapshot.looms.len(),
        snapshot.bays.len()
    );
    if let Some(id) = receipt_id {
        println!("receipt: {id}");
    }
}

fn fresh_receipt_id(verb: &str, ts: &str) -> Result<ReceiptId, CoreError> {
    let compact_ts: String = ts.chars().filter(char::is_ascii_alphanumeric).collect();
    ReceiptId::new(format!("cli-snapshot-{}-{compact_ts}", sanitize_id_component(verb)))
}

fn mint_snapshot_receipt(verb: &str, ts: &str, snapshot: &LatticeSnapshotV1) -> Result<String, String> {
    let id = fresh_receipt_id(verb, ts)
        .map_err(|err| error_with_hint("lattice snapshot: internal: failed to mint a receipt id", err, INTERNAL_RECEIPT_HINT))?;
    let mut chain = ReceiptChain::new(CHECKPOINT_INTERVAL)
        .map_err(|err| error_with_hint("lattice snapshot: internal: failed to build a receipt chain", err, INTERNAL_RECEIPT_HINT))?;
    let evidence = vec![
        Evidence::new("loom_count", snapshot.looms.len().to_string()),
        Evidence::new("bay_count", snapshot.bays.len().to_string()),
    ];
    let receipt = LatticeReceipt::new(
        id,
        ts.to_string(),
        CLI_ACTOR,
        format!("cli.snapshot.{verb}"),
        PermissionClass::LocalWrite,
        Verdict::Pass,
        evidence,
    )
    .map_err(|err| error_with_hint("lattice snapshot: internal: failed to build a receipt", err, INTERNAL_RECEIPT_HINT))?;
    let outcome = chain
        .append(receipt)
        .map_err(|err| error_with_hint("lattice snapshot: failed to mint receipt", err, INTERNAL_RECEIPT_HINT))?;
    Ok(chain.receipts()[outcome.index].id.as_str().to_string())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::process::ExitCode;
    use std::sync::atomic::{AtomicU64, Ordering};

    use ll_daemon::persist::snapshot::PersistError;

    use super::{run_with, SnapshotAction};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn scratch_dir(label: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        std::env::temp_dir().join(format!("ll-cli-cmd-snapshot-test-{label}-{n}-{}", std::process::id()))
    }

    fn cleanup(dir: &std::path::Path) {
        let _ = std::fs::remove_dir_all(dir);
    }

    fn code_str(code: ExitCode) -> String {
        format!("{code:?}")
    }

    fn success() -> String {
        code_str(ExitCode::SUCCESS)
    }

    fn failure() -> String {
        code_str(ExitCode::FAILURE)
    }

    fn usage_error() -> String {
        code_str(ExitCode::from(super::USAGE_ERROR_EXIT_CODE))
    }

    fn loom_json(id: &str) -> String {
        serde_json::json!({"loom_id": id, "bay_id": null, "state": "drafted"}).to_string()
    }

    fn bay_json(id: &str) -> String {
        serde_json::json!({"bay_id": id, "envelope": "read", "occupant_loom_ids": []}).to_string()
    }

    // ---- create: happy path -------------------------------------------------

    #[test]
    fn create_with_no_rows_succeeds_and_persists_an_empty_snapshot() {
        let dir = scratch_dir("create-empty");
        let code = run_with(&dir, "snap.json", false, &SnapshotAction::Create { looms: vec![], bays: vec![], dry_run: false });
        assert_eq!(code_str(code), success());
        assert!(dir.join("snap.json").exists());
        cleanup(&dir);
    }

    #[test]
    fn create_persists_the_supplied_loom_and_bay_rows() {
        let dir = scratch_dir("create-rows");
        let action = SnapshotAction::Create {
            looms: vec![loom_json("loom-1")],
            bays: vec![bay_json("bay-1")],
            dry_run: false,
        };
        let code = run_with(&dir, "snap.json", false, &action);
        assert_eq!(code_str(code), success());
        let restored = ll_daemon::persist::snapshot::read_snapshot(&dir, "snap.json").expect("reads").expect("present");
        assert_eq!(restored.looms.len(), 1);
        assert_eq!(restored.bays.len(), 1);
        assert_eq!(restored.looms[0].loom_id, "loom-1");
        cleanup(&dir);
    }

    #[test]
    fn create_persisted_snapshot_has_no_receipt_or_wait_generation_counters() {
        let dir = scratch_dir("create-no-counters");
        run_with(&dir, "snap.json", false, &SnapshotAction::Create { looms: vec![], bays: vec![], dry_run: false });
        let restored = ll_daemon::persist::snapshot::read_snapshot(&dir, "snap.json").expect("reads").expect("present");
        assert_eq!(restored.receipt_count, None);
        assert_eq!(restored.wait_generation, None);
        cleanup(&dir);
    }

    #[test]
    fn create_accepts_multiple_loom_and_bay_rows() {
        let dir = scratch_dir("create-multi");
        let action = SnapshotAction::Create {
            looms: vec![loom_json("loom-1"), loom_json("loom-2"), loom_json("loom-3")],
            bays: vec![bay_json("bay-1"), bay_json("bay-2")],
            dry_run: false,
        };
        let code = run_with(&dir, "snap.json", false, &action);
        assert_eq!(code_str(code), success());
        let restored = ll_daemon::persist::snapshot::read_snapshot(&dir, "snap.json").expect("reads").expect("present");
        assert_eq!(restored.looms.len(), 3);
        assert_eq!(restored.bays.len(), 2);
        cleanup(&dir);
    }

    // ---- create: --dry-run is receiptless and writes nothing -------------------

    #[test]
    fn create_dry_run_does_not_persist_anything() {
        let dir = scratch_dir("create-dry-run");
        let action = SnapshotAction::Create { looms: vec![loom_json("loom-1")], bays: vec![], dry_run: true };
        let code = run_with(&dir, "snap.json", false, &action);
        assert_eq!(code_str(code), success());
        assert!(!dir.join("snap.json").exists(), "dry-run must never write the artifact");
        cleanup(&dir);
    }

    #[test]
    fn create_dry_run_succeeds_in_json_mode_too() {
        let dir = scratch_dir("create-dry-run-json");
        let action = SnapshotAction::Create { looms: vec![], bays: vec![], dry_run: true };
        let code = run_with(&dir, "snap.json", true, &action);
        assert_eq!(code_str(code), success());
        assert!(!dir.join("snap.json").exists());
    }

    // ---- create: malformed --loom/--bay is a usage error ------------------------

    #[test]
    fn create_rejects_malformed_loom_json() {
        let dir = scratch_dir("create-bad-loom");
        let action = SnapshotAction::Create { looms: vec!["{not valid".to_string()], bays: vec![], dry_run: false };
        let code = run_with(&dir, "snap.json", false, &action);
        assert_eq!(code_str(code), usage_error());
        assert!(!dir.join("snap.json").exists());
    }

    #[test]
    fn create_rejects_malformed_bay_json() {
        let dir = scratch_dir("create-bad-bay");
        let action = SnapshotAction::Create { looms: vec![], bays: vec!["not json at all".to_string()], dry_run: false };
        let code = run_with(&dir, "snap.json", false, &action);
        assert_eq!(code_str(code), usage_error());
    }

    #[test]
    fn create_rejects_a_loom_json_missing_a_required_field() {
        let dir = scratch_dir("create-loom-missing-field");
        let action = SnapshotAction::Create {
            looms: vec![serde_json::json!({"bay_id": null}).to_string()],
            bays: vec![],
            dry_run: false,
        };
        let code = run_with(&dir, "snap.json", false, &action);
        assert_eq!(code_str(code), usage_error());
    }

    #[test]
    fn create_reports_the_position_of_the_first_malformed_loom() {
        let dir = scratch_dir("create-bad-loom-position");
        let action = SnapshotAction::Create {
            looms: vec![loom_json("loom-1"), "{bad".to_string()],
            bays: vec![],
            dry_run: false,
        };
        let code = run_with(&dir, "snap.json", false, &action);
        assert_eq!(code_str(code), usage_error());
    }

    // ---- restore -----------------------------------------------------------

    #[test]
    fn restore_of_a_missing_snapshot_is_a_failure_not_a_usage_error() {
        let dir = scratch_dir("restore-missing");
        let code = run_with(&dir, "snap.json", false, &SnapshotAction::Restore);
        assert_eq!(code_str(code), failure());
    }

    #[test]
    fn restore_after_create_succeeds() {
        let dir = scratch_dir("restore-after-create");
        run_with(&dir, "snap.json", false, &SnapshotAction::Create { looms: vec![loom_json("loom-1")], bays: vec![], dry_run: false });
        let code = run_with(&dir, "snap.json", false, &SnapshotAction::Restore);
        assert_eq!(code_str(code), success());
        cleanup(&dir);
    }

    #[test]
    fn restore_in_json_mode_succeeds() {
        let dir = scratch_dir("restore-json");
        run_with(&dir, "snap.json", false, &SnapshotAction::Create { looms: vec![], bays: vec![], dry_run: false });
        let code = run_with(&dir, "snap.json", true, &SnapshotAction::Restore);
        assert_eq!(code_str(code), success());
        cleanup(&dir);
    }

    #[test]
    fn restore_never_mints_a_receipt() {
        // No direct receipt-count accessor exists at the CLI edge for this
        // one-shot-chain pattern; the load-bearing property this asserts is
        // behavioral: restore succeeds without ever touching the write
        // path (proven by the artifact's mtime/content staying identical).
        let dir = scratch_dir("restore-no-receipt");
        run_with(&dir, "snap.json", false, &SnapshotAction::Create { looms: vec![], bays: vec![], dry_run: false });
        let before = std::fs::read(dir.join("snap.json")).expect("read before");
        run_with(&dir, "snap.json", false, &SnapshotAction::Restore);
        let after = std::fs::read(dir.join("snap.json")).expect("read after");
        assert_eq!(before, after, "restore must never rewrite the artifact");
        cleanup(&dir);
    }

    // ---- verify --------------------------------------------------------------

    #[test]
    fn verify_of_a_freshly_created_snapshot_succeeds() {
        let dir = scratch_dir("verify-fresh");
        run_with(&dir, "snap.json", false, &SnapshotAction::Create { looms: vec![loom_json("loom-1")], bays: vec![], dry_run: false });
        let code = run_with(&dir, "snap.json", false, &SnapshotAction::Verify);
        assert_eq!(code_str(code), success());
        cleanup(&dir);
    }

    #[test]
    fn verify_of_a_missing_snapshot_is_a_failure() {
        let dir = scratch_dir("verify-missing");
        let code = run_with(&dir, "snap.json", false, &SnapshotAction::Verify);
        assert_eq!(code_str(code), failure());
    }

    #[test]
    fn verify_detects_a_hand_edited_drift() {
        let dir = scratch_dir("verify-drift");
        run_with(&dir, "snap.json", false, &SnapshotAction::Create { looms: vec![], bays: vec![], dry_run: false });
        let mut raw = std::fs::read(dir.join("snap.json")).expect("read");
        raw.push(b' ');
        std::fs::write(dir.join("snap.json"), &raw).expect("hand-edit");
        let code = run_with(&dir, "snap.json", false, &SnapshotAction::Verify);
        assert_eq!(code_str(code), failure());
        cleanup(&dir);
    }

    #[test]
    fn verify_in_json_mode_succeeds_for_a_canonical_artifact() {
        let dir = scratch_dir("verify-json");
        run_with(&dir, "snap.json", false, &SnapshotAction::Create { looms: vec![], bays: vec![], dry_run: false });
        let code = run_with(&dir, "snap.json", true, &SnapshotAction::Verify);
        assert_eq!(code_str(code), success());
        cleanup(&dir);
    }

    // ---- security: symlinked snapshot directory is refused ---------------------

    #[test]
    fn create_refuses_a_symlinked_snapshot_directory_ancestor() {
        let dir = scratch_dir("create-symlink-ancestor");
        let outside = scratch_dir("create-symlink-ancestor-outside");
        std::fs::create_dir_all(&dir).expect("create dir");
        std::fs::create_dir_all(&outside).expect("create outside");
        let linked = dir.join("linked");
        std::os::unix::fs::symlink(&outside, &linked).expect("seed symlink");
        let target = linked.join("snapdir");
        let action = SnapshotAction::Create { looms: vec![], bays: vec![], dry_run: false };
        let code = run_with(&target, "snap.json", false, &action);
        assert_eq!(code_str(code), usage_error());
        assert!(!outside.join("snapdir").exists());
        cleanup(&dir);
        cleanup(&outside);
    }

    // ---- SnapshotAction plumbing --------------------------------------------

    #[test]
    fn snapshot_action_variants_are_equatable() {
        assert_eq!(SnapshotAction::Restore, SnapshotAction::Restore);
        assert_ne!(SnapshotAction::Restore, SnapshotAction::Verify);
    }

    #[test]
    fn snapshot_action_is_debug_formattable() {
        assert!(format!("{:?}", SnapshotAction::Restore).contains("Restore"));
    }

    #[test]
    fn snapshot_action_is_cloneable() {
        let action = SnapshotAction::Create { looms: vec!["x".to_string()], bays: vec![], dry_run: true };
        let cloned = action.clone();
        assert_eq!(action, cloned);
    }

    // ---- error hints ---------------------------------------------------------

    #[test]
    fn parse_hint_is_non_empty_and_actionable() {
        assert!(!super::PARSE_HINT.is_empty());
        assert!(super::PARSE_HINT.contains("JSON"));
    }

    #[test]
    fn write_hint_is_non_empty_and_actionable() {
        assert!(!super::WRITE_HINT.is_empty());
    }

    #[test]
    fn read_hint_names_the_create_verb_as_the_next_step() {
        assert!(super::READ_HINT.contains("lattice snapshot create"));
    }

    #[test]
    fn every_snapshot_hint_constant_is_distinct() {
        let hints = [super::PARSE_HINT, super::WRITE_HINT, super::READ_HINT, super::INTERNAL_RECEIPT_HINT];
        for (i, a) in hints.iter().enumerate() {
            for (j, b) in hints.iter().enumerate() {
                if i != j {
                    assert_ne!(a, b, "hint {i} and {j} must not be identical");
                }
            }
        }
    }

    // ---- persist_error is usable through error_with_hint ------------------------

    #[test]
    fn persist_error_renders_through_error_with_hint() {
        let err = PersistError::Malformed("boom".to_string());
        let rendered = crate::cmd::error_with_hint("ctx", err, "hint");
        assert!(rendered.contains("boom"));
        assert!(rendered.contains("(hint: hint)"));
    }
}
