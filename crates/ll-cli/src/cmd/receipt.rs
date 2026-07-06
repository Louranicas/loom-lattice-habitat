//! `lattice receipt <verb>` — T2.5 fills the `verify --chain` leaf T2.3 froze
//! as a B4 stub. `list`/`show` remain honest stubs (no daemon-side
//! `receipt.*` Socket API handler exists yet —
//! `ll_protocol::{METHOD_RECEIPT_LIST, METHOD_RECEIPT_SHOW,
//! METHOD_RECEIPT_VERIFY}` still only carry the typed wire contract for a
//! future daemon dispatch; see `ll_daemon::api`'s module docs).
//!
//! `verify --chain <path>` is deliberately **file-based, not socket-based**:
//! a `lattice.receipt.v1` chain is a plain JSON array on disk (whatever
//! produced it — `ll_daemon::mvp`'s MVP loop, a future `receipt.export`
//! verb, or a hand-authored fixture), so verifying it needs no running
//! daemon at all. This mirrors `lattice bay validate`'s own file-based (not
//! socket-based) verb, and means this leaf is a **general-purpose** chain
//! verifier — it is not hard-wired to any one producer, though every chain
//! `ll_daemon::mvp::run_mvp` produces (serialized via
//! [`ll_core::to_chain_json`]) is exactly the shape it accepts.
//!
//! Honest-degraded law: `verify --chain` never reports success on a chain it
//! has not actually re-verified from genesis
//! ([`ll_core::ReceiptChain::verify_full`]). A missing file, malformed JSON,
//! or a broken hash-link/Merkle-root all fail loudly (non-zero exit) —
//! never fabricated as green.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Subcommand;
use ll_core::{parse_chain_json, CoreError, ReceiptChain};
use serde_json::json;

use crate::cmd::not_implemented;

/// The [`ReceiptChain`] checkpoint interval `verify --chain` reconstructs
/// the chain with. Verification re-derives checkpoint bookkeeping purely by
/// scanning for Merkle-anchor receipts already present in the file
/// ([`ReceiptChain::from_receipts`]); this constant never changes which
/// anchors are found or how verification behaves — [`ReceiptChain::new`]/
/// [`ReceiptChain::from_receipts`] only require it to be non-zero.
const VERIFY_CHECKPOINT_INTERVAL: usize = 1_000;

/// `lattice receipt <verb>`.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum ReceiptAction {
    /// List receipts (not implemented at this phase).
    List,
    /// Show one receipt by id (not implemented at this phase).
    Show {
        /// The receipt to show.
        id: String,
    },
    /// Verify a `lattice.receipt.v1` chain file end-to-end from genesis.
    Verify {
        /// Path to a JSON file holding a chain: an array of
        /// `lattice.receipt.v1` receipts in append order (e.g. as produced
        /// by [`ll_core::to_chain_json`]).
        #[arg(long)]
        chain: PathBuf,
    },
}

/// One failure mode [`verify_chain_file`] can report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyChainError {
    /// The file could not be read (missing, permissions, not a file, ...).
    Read {
        /// The path that could not be read.
        path: String,
        /// A human-readable IO-failure reason.
        reason: String,
    },
    /// The file's contents did not parse as a well-formed JSON array of
    /// `lattice.receipt.v1` receipts, an entry failed
    /// [`ll_core::LatticeReceipt::validate`], or an anchor's evidence
    /// described an out-of-range segment.
    Parse(CoreError),
    /// The chain re-verified from disk failed hash-linkage/Merkle-root
    /// integrity, or the file held an empty array.
    Verify(CoreError),
}

impl std::fmt::Display for VerifyChainError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VerifyChainError::Read { path, reason } => {
                write!(f, "failed to read chain file '{path}': {reason}")
            }
            VerifyChainError::Parse(err) => write!(f, "failed to parse chain file: {err}"),
            VerifyChainError::Verify(err) => write!(f, "chain failed verification: {err}"),
        }
    }
}

impl std::error::Error for VerifyChainError {}

/// A successful [`verify_chain_file`] report: how many receipts/checkpoints
/// the reconstructed chain carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyChainReport {
    /// The path that was verified.
    pub path: String,
    /// Total receipt count (including Merkle-anchor receipts).
    pub receipt_count: usize,
    /// Number of Merkle checkpoints found in the chain.
    pub checkpoint_count: usize,
}

/// Reads `path`, parses it as a `lattice.receipt.v1` chain, and verifies it
/// from genesis ([`ReceiptChain::verify_full`]).
///
/// # Errors
///
/// Returns [`VerifyChainError::Read`] if `path` cannot be read,
/// [`VerifyChainError::Parse`] if its contents are not a well-formed chain,
/// or [`VerifyChainError::Verify`] if the reconstructed chain fails full
/// verification (including the empty-chain case).
pub fn verify_chain_file(path: &Path) -> Result<VerifyChainReport, VerifyChainError> {
    let raw = fs::read_to_string(path).map_err(|err| VerifyChainError::Read {
        path: path.display().to_string(),
        reason: err.to_string(),
    })?;
    let receipts = parse_chain_json(&raw).map_err(VerifyChainError::Parse)?;
    let chain = ReceiptChain::from_receipts(receipts, VERIFY_CHECKPOINT_INTERVAL)
        .map_err(VerifyChainError::Parse)?;
    chain.verify_full().map_err(VerifyChainError::Verify)?;
    Ok(VerifyChainReport {
        path: path.display().to_string(),
        receipt_count: chain.len(),
        checkpoint_count: chain.checkpoints().len(),
    })
}

/// Runs `lattice receipt <verb>`.
///
/// `list`/`show` are honest B4 stubs (see the module docs); `verify --chain
/// <path>` is fully implemented: exit `0` if the chain re-verifies from
/// genesis, `1` if it parses but fails verification, `2` if the file cannot
/// be read or does not parse as a well-formed chain at all.
#[must_use]
pub fn run(json_flag: bool, action: &ReceiptAction) -> ExitCode {
    match action {
        ReceiptAction::List => not_implemented("receipt", "list"),
        ReceiptAction::Show { id: _ } => not_implemented("receipt", "show"),
        ReceiptAction::Verify { chain } => run_verify(json_flag, chain),
    }
}

/// Implements `lattice receipt verify --chain <path>`.
fn run_verify(json_flag: bool, path: &Path) -> ExitCode {
    match verify_chain_file(path) {
        Ok(report) => {
            print_success(json_flag, &report);
            ExitCode::SUCCESS
        }
        Err(err) => {
            let code = if matches!(err, VerifyChainError::Verify(_)) {
                ExitCode::FAILURE
            } else {
                ExitCode::from(2)
            };
            print_failure(json_flag, path, &err);
            code
        }
    }
}

fn print_success(json_flag: bool, report: &VerifyChainReport) {
    if json_flag {
        println!(
            "{}",
            json!({
                "path": report.path,
                "valid": true,
                "receipt_count": report.receipt_count,
                "checkpoint_count": report.checkpoint_count,
            })
        );
    } else {
        println!(
            "OK    {} ({} receipt(s), {} checkpoint(s))",
            report.path, report.receipt_count, report.checkpoint_count
        );
    }
}

fn print_failure(json_flag: bool, path: &Path, err: &VerifyChainError) {
    if json_flag {
        println!(
            "{}",
            json!({
                "path": path.display().to_string(),
                "valid": false,
                "error": err.to_string(),
            })
        );
    } else {
        println!("FAIL  {}", path.display());
        for line in err.to_string().lines() {
            println!("        {line}");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::path::PathBuf;
    use std::process::ExitCode;
    use std::sync::atomic::{AtomicU64, Ordering};

    use ll_core::{
        to_chain_json, BayId, Evidence, LatticeReceipt, LoomId, PermissionClass, ReceiptChain,
        ReceiptId, SeatId, Verdict,
    };

    use super::{run, run_verify, verify_chain_file, ReceiptAction, VerifyChainError};

    // The `unique_test_dir` idiom (`ARCHITECTURE_CRATES.md` §6): every test
    // writes its own scratch chain file so parallel `cargo test` runs never
    // collide on the same path. Helper functions return `Result` rather than
    // `.expect()`-ing internally — only `#[test]` functions themselves (or
    // code nested under an explicit `#[cfg(test)]` item) are recognized by
    // clippy's `allow-expect-in-tests`/`allow-unwrap-in-tests` carve-out.
    static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn unique_path(label: &str) -> PathBuf {
        let n = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "ll-cli-receipt-verify-test-{}-{label}-{n}.json",
            std::process::id()
        ))
    }

    fn write_file(path: &std::path::Path, contents: &str) -> std::io::Result<()> {
        let mut file = std::fs::File::create(path)?;
        file.write_all(contents.as_bytes())
    }

    fn valid_receipt(seq: usize) -> LatticeReceipt {
        LatticeReceipt::new(
            ReceiptId::new(format!("receipt-{seq:04}")).unwrap(),
            "2026-07-06T00:00:00Z",
            format!("tester-{seq}"),
            "test.action",
            PermissionClass::Read,
            Verdict::Pass,
            vec![Evidence::new("kind", format!("value-{seq}"))],
        )
        .unwrap()
        .with_bay_id(BayId::new("bay-command").unwrap())
        .with_loom_id(LoomId::new("loom-1").unwrap())
        .with_seat_id(SeatId::new("seat-1").unwrap())
    }

    fn build_chain(n: usize, interval: usize) -> ReceiptChain {
        let mut chain = ReceiptChain::new(interval).unwrap();
        for i in 0..n {
            chain.append(valid_receipt(i)).unwrap();
        }
        chain
    }

    fn write_chain_file(label: &str, chain: &ReceiptChain) -> PathBuf {
        let path = unique_path(label);
        let json = to_chain_json(chain.receipts()).unwrap();
        write_file(&path, &json).unwrap();
        path
    }

    fn verify_action(path: PathBuf) -> ReceiptAction {
        ReceiptAction::Verify { chain: path }
    }

    // ---- list / show remain honest stubs ---------------------------------

    #[test]
    fn list_is_not_implemented() {
        let code = run(true, &ReceiptAction::List);
        assert_eq!(
            format!("{code:?}"),
            format!(
                "{:?}",
                ExitCode::from(crate::cmd::NOT_IMPLEMENTED_EXIT_CODE)
            )
        );
    }

    #[test]
    fn show_is_not_implemented() {
        let code = run(
            false,
            &ReceiptAction::Show {
                id: "r-1".to_string(),
            },
        );
        assert_eq!(
            format!("{code:?}"),
            format!(
                "{:?}",
                ExitCode::from(crate::cmd::NOT_IMPLEMENTED_EXIT_CODE)
            )
        );
    }

    #[test]
    fn list_and_show_never_return_success() {
        for action in [
            ReceiptAction::List,
            ReceiptAction::Show {
                id: "x".to_string(),
            },
        ] {
            let code = run(true, &action);
            assert_ne!(format!("{code:?}"), format!("{:?}", ExitCode::SUCCESS));
        }
    }

    #[test]
    fn receipt_action_variants_are_equatable() {
        assert_eq!(ReceiptAction::List, ReceiptAction::List);
        assert_ne!(
            ReceiptAction::List,
            ReceiptAction::Verify {
                chain: unique_path("neq")
            }
        );
        assert_ne!(
            ReceiptAction::List,
            ReceiptAction::Show {
                id: "x".to_string()
            }
        );
    }

    #[test]
    fn verify_action_equality_is_by_path() {
        let a = ReceiptAction::Verify {
            chain: PathBuf::from("a.json"),
        };
        let b = ReceiptAction::Verify {
            chain: PathBuf::from("a.json"),
        };
        let c = ReceiptAction::Verify {
            chain: PathBuf::from("b.json"),
        };
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    // ---- verify_chain_file: happy paths ------------------------------------

    #[test]
    fn verify_chain_file_accepts_a_valid_untampered_chain() {
        let chain = build_chain(3, 1_000);
        let path = write_chain_file("valid-chain", &chain);
        let report = verify_chain_file(&path).expect("verifies");
        assert_eq!(report.receipt_count, 3);
        assert_eq!(report.checkpoint_count, 0);
        assert_eq!(report.path, path.display().to_string());
    }

    #[test]
    fn verify_chain_file_reports_checkpoint_count_when_anchors_are_present() {
        let chain = build_chain(4, 4); // exactly one Merkle anchor mints
        let path = write_chain_file("with-anchor", &chain);
        let report = verify_chain_file(&path).expect("verifies");
        assert_eq!(report.receipt_count, 5); // 4 real + 1 anchor
        assert_eq!(report.checkpoint_count, 1);
    }

    #[test]
    fn verify_chain_file_accepts_a_single_receipt_chain() {
        let chain = build_chain(1, 1_000);
        let path = write_chain_file("single-receipt", &chain);
        assert!(verify_chain_file(&path).is_ok());
    }

    #[test]
    fn verify_chain_file_accepts_a_large_chain_with_multiple_checkpoints() {
        let chain = build_chain(12, 4);
        let path = write_chain_file("multi-checkpoint", &chain);
        let report = verify_chain_file(&path).expect("verifies");
        assert_eq!(report.checkpoint_count, 3);
    }

    // ---- verify_chain_file: failure paths ----------------------------------

    #[test]
    fn verify_chain_file_rejects_a_missing_file() {
        let path = unique_path("missing");
        let err = verify_chain_file(&path).expect_err("must fail");
        assert!(matches!(err, VerifyChainError::Read { .. }));
    }

    #[test]
    fn verify_chain_file_rejects_malformed_json() {
        let path = unique_path("malformed");
        write_file(&path, "{not valid json").unwrap();
        let err = verify_chain_file(&path).expect_err("must fail");
        assert!(matches!(err, VerifyChainError::Parse(_)));
    }

    #[test]
    fn verify_chain_file_rejects_an_empty_json_array() {
        let path = unique_path("empty-array");
        write_file(&path, "[]").unwrap();
        let err = verify_chain_file(&path).expect_err("must fail: an empty chain cannot verify");
        assert!(matches!(err, VerifyChainError::Verify(_)));
    }

    #[test]
    fn verify_chain_file_rejects_a_json_object_that_is_not_an_array() {
        let path = unique_path("not-an-array");
        write_file(&path, r#"{"schema":"lattice.receipt.v1"}"#).unwrap();
        let err = verify_chain_file(&path).expect_err("must fail");
        assert!(matches!(err, VerifyChainError::Parse(_)));
    }

    #[test]
    fn verify_chain_file_rejects_an_entry_with_wrong_schema_constant() {
        let chain = build_chain(2, 1_000);
        // Directly corrupt via re-serialization: swap in a bad schema value.
        let json = to_chain_json(chain.receipts()).unwrap();
        let corrupted = json.replacen("lattice.receipt.v1", "other.schema.v1", 1);
        let path = unique_path("bad-schema");
        write_file(&path, &corrupted).unwrap();
        let err = verify_chain_file(&path).expect_err("must fail");
        assert!(matches!(err, VerifyChainError::Parse(_)));
        // untouched local `chain` proves this test never mutates the
        // original in-memory chain, only the on-disk corrupted copy.
        assert_eq!(chain.len(), 2);
        let _ = chain.checkpoints();
    }

    #[test]
    fn verify_chain_file_detects_a_tampered_hash_self() {
        let chain = build_chain(3, 1_000);
        let mut receipts = chain.receipts().to_vec();
        receipts[1].hash_self = Some("f".repeat(64));
        let json = to_chain_json(&receipts).unwrap();
        let path = unique_path("tampered-hash-self");
        write_file(&path, &json).unwrap();
        let err = verify_chain_file(&path).expect_err("must fail");
        assert!(matches!(err, VerifyChainError::Verify(_)));
    }

    #[test]
    fn verify_chain_file_detects_a_tampered_actor_after_sealing() {
        let chain = build_chain(3, 1_000);
        let mut receipts = chain.receipts().to_vec();
        receipts[0].actor = "attacker".to_string();
        let json = to_chain_json(&receipts).unwrap();
        let path = unique_path("tampered-actor");
        write_file(&path, &json).unwrap();
        let err = verify_chain_file(&path).expect_err("must fail");
        assert!(matches!(err, VerifyChainError::Verify(_)));
    }

    #[test]
    fn verify_chain_file_detects_a_broken_hash_prev_link() {
        let chain = build_chain(3, 1_000);
        let mut receipts = chain.receipts().to_vec();
        receipts[2].hash_prev = Some("b".repeat(64));
        let json = to_chain_json(&receipts).unwrap();
        let path = unique_path("broken-hash-prev");
        write_file(&path, &json).unwrap();
        let err = verify_chain_file(&path).expect_err("must fail");
        assert!(matches!(err, VerifyChainError::Verify(_)));
    }

    #[test]
    fn verify_chain_file_detects_a_tampered_merkle_root() {
        let chain = build_chain(4, 4);
        let anchor_index = chain.checkpoints()[0].anchor_index;
        let mut receipts = chain.receipts().to_vec();
        receipts[anchor_index].evidence[0].value = "f".repeat(64);
        // Reseal the anchor's own hash_self so only the ROOT content (not
        // the hash-link) is corrupted — proving the root check fires on its
        // own, independent of hash-linkage.
        let resealed = receipts[anchor_index].compute_hash_self().unwrap();
        receipts[anchor_index].hash_self = Some(resealed);
        let json = to_chain_json(&receipts).unwrap();
        let path = unique_path("tampered-merkle-root");
        write_file(&path, &json).unwrap();
        let err = verify_chain_file(&path).expect_err("must fail");
        assert!(matches!(err, VerifyChainError::Verify(_)));
    }

    #[test]
    fn verify_chain_file_error_display_messages_are_informative() {
        let path = unique_path("display-missing");
        let err = verify_chain_file(&path).expect_err("must fail");
        let text = err.to_string();
        assert!(text.contains("failed to read chain file"));
    }

    // ---- run() / run_verify(): exit codes ----------------------------------

    #[test]
    fn run_verify_chain_exits_success_on_a_valid_chain() {
        let chain = build_chain(3, 1_000);
        let path = write_chain_file("run-verify-success", &chain);
        let code = run(false, &verify_action(path));
        assert_eq!(format!("{code:?}"), format!("{:?}", ExitCode::SUCCESS));
    }

    #[test]
    fn run_verify_chain_exits_success_with_json_flag_on_a_valid_chain() {
        let chain = build_chain(3, 1_000);
        let path = write_chain_file("run-verify-success-json", &chain);
        let code = run(true, &verify_action(path));
        assert_eq!(format!("{code:?}"), format!("{:?}", ExitCode::SUCCESS));
    }

    #[test]
    fn run_verify_chain_exits_failure_on_a_tampered_chain() {
        let chain = build_chain(3, 1_000);
        let mut receipts = chain.receipts().to_vec();
        receipts[1].actor = "attacker".to_string();
        let json = to_chain_json(&receipts).unwrap();
        let path = unique_path("run-verify-tampered");
        write_file(&path, &json).unwrap();
        let code = run(false, &verify_action(path));
        assert_eq!(format!("{code:?}"), format!("{:?}", ExitCode::FAILURE));
    }

    #[test]
    fn run_verify_chain_exits_two_on_a_missing_file() {
        let path = unique_path("run-verify-missing");
        let code = run_verify(false, &path);
        assert_eq!(format!("{code:?}"), format!("{:?}", ExitCode::from(2)));
    }

    #[test]
    fn run_verify_chain_exits_two_on_malformed_json() {
        let path = unique_path("run-verify-malformed");
        write_file(&path, "not json at all").unwrap();
        let code = run_verify(false, &path);
        assert_eq!(format!("{code:?}"), format!("{:?}", ExitCode::from(2)));
    }

    #[test]
    fn run_verify_chain_never_returns_success_for_a_missing_file() {
        let path = unique_path("run-verify-never-success");
        let code = run_verify(true, &path);
        assert_ne!(format!("{code:?}"), format!("{:?}", ExitCode::SUCCESS));
    }

    #[test]
    fn run_dispatches_verify_variant_through_the_shared_run_function() {
        let chain = build_chain(2, 1_000);
        let path = write_chain_file("run-dispatches-verify", &chain);
        let code = run(false, &ReceiptAction::Verify { chain: path });
        assert_eq!(format!("{code:?}"), format!("{:?}", ExitCode::SUCCESS));
    }

    #[test]
    fn verify_chain_file_is_stable_across_repeated_calls() {
        let chain = build_chain(5, 1_000);
        let path = write_chain_file("repeated-calls", &chain);
        let first = verify_chain_file(&path).expect("verifies");
        let second = verify_chain_file(&path).expect("verifies again");
        assert_eq!(first, second);
    }

    #[test]
    fn verify_chain_file_accepts_receipts_carrying_bay_loom_seat_ids() {
        // valid_receipt() attaches bay_id/loom_id/seat_id to every entry;
        // this proves the lattice.receipt.v1 extension fields round-trip
        // through the file without breaking verification.
        let chain = build_chain(2, 1_000);
        let path = write_chain_file("with-extension-ids", &chain);
        let report = verify_chain_file(&path).expect("verifies");
        assert_eq!(report.receipt_count, 2);
    }
}
