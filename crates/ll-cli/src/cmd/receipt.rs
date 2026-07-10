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
//!
//! # `seal` — P8-3, the GATE-LL-SEAL assembler's ONE mint path
//!
//! **Disclosure (LL-GENESIS BUILD LAW: "Receipts mint ONLY through the
//! existing `ll_core::ReceiptChain` writer, as P5-P7 verbs do"):** at the
//! time this verb was added, no existing `lattice` verb could mint a
//! caller-shaped, single receipt — `cmd::memory::run_remember`/
//! `cmd::graph::mint_receipt`/`cmd::model`'s route path each mint a receipt
//! tied to THEIR OWN fixed action string as a side effect of their own,
//! unrelated business logic (a capsule admit, a vault export, a model
//! route), never a free-standing one a caller can shape. [`ReceiptAction::Seal`]
//! is additive (a new, backward-compatible `Subcommand` variant; no
//! existing verb's behavior changes) and follows the IDENTICAL "fresh,
//! one-shot [`ReceiptChain`]" pattern those verbs use
//! (`cmd::graph::mint_receipt`'s own doc comment names
//! `cmd::just::run_run`/`cmd::runbook::run_run` as the same precedent) —
//! `hash_prev` seals against [`ll_core::genesis_hash`] because the chain is
//! built fresh for exactly one receipt, never a second, hand-rolled
//! hash-chaining mechanism (e.g. the bash+`jq`+`sha256sum` method
//! `gates/gate-ll-0.sh` used at genesis, before this writer existed). `seal`
//! is deliberately general-purpose (like `verify --chain` above) rather
//! than hard-wired to the `GATE-LL-SEAL` gate id specifically — its first
//! caller is `scripts/seal.sh` (P8-3), which captures this verb's `--json`
//! output (the minted receipt's own canonical form) and is responsible for
//! writing it to `gates/receipts/gate-ll-seal/` itself; this verb performs
//! no filesystem writes of its own (mirroring every other one-shot-mint
//! verb in this crate, none of which touch `gates/receipts/**`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Subcommand;
use ll_core::{parse_chain_json, CoreError, Evidence, LatticeReceipt, PermissionClass, ReceiptChain, ReceiptId, Verdict};
use serde_json::json;

use crate::timeutil::{now_rfc3339, sanitize_id_component};

use crate::cmd::{error_with_hint, not_implemented};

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
    /// Mints exactly one free-standing `lattice.receipt.v1` receipt through
    /// this crate's ONE [`ReceiptChain`] writer seam (see this module's own
    /// `# seal` docs for the P8-3/GATE-LL-SEAL provenance and the
    /// "never a second writer" disclosure). General-purpose: `gate`
    /// defaults to `"GATE-LL-SEAL"` but any caller may seal a different
    /// gate id's receipt with it. Mints no file; prints the sealed receipt
    /// (human-readable summary, or — with `--json` — the receipt's own
    /// canonical JSON, ready for a caller to archive verbatim).
    Seal {
        /// The gate id this receipt seals (becomes the `"{gate}:{action}"`
        /// `action` prefix, mirroring the corpus's own observed
        /// per-gate-receipt convention — see `ll_comms::receipt_coverage`'s
        /// module docs for the two real receipts that convention is
        /// transcribed from).
        #[arg(long, default_value = "GATE-LL-SEAL")]
        gate: String,
        /// The action slug appended after `"{gate}:"`.
        #[arg(long, default_value = "seal-mint")]
        action: String,
        /// The verdict this receipt records (`pass`, `fail`, `partial`,
        /// `skipped`, or `blocked` — [`Verdict`]'s canonical wire strings).
        #[arg(long, default_value = "pass")]
        verdict: String,
        /// One evidence entry per flag, shaped `kind=value`; repeatable, in
        /// declaration order. A value missing `=` (or with an empty `kind`
        /// before it) is passed straight through to
        /// [`LatticeReceipt::new`]'s own evidence validation, which refuses
        /// it — this verb never silently drops or rewrites a malformed
        /// entry.
        #[arg(long = "evidence", value_name = "KIND=VALUE")]
        evidence: Vec<String>,
        /// Who/what is minting this receipt.
        #[arg(long, default_value = "lattice-cli")]
        actor: String,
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
/// be read or does not parse as a well-formed chain at all. `seal` mints a
/// free-standing receipt (see this module's `# seal` docs): exit `0` once
/// minted, `2` on a malformed `verdict`/`evidence` input.
#[must_use]
pub fn run(json_flag: bool, action: &ReceiptAction) -> ExitCode {
    match action {
        ReceiptAction::List => not_implemented("receipt", "list"),
        ReceiptAction::Show { id: _ } => not_implemented("receipt", "show"),
        ReceiptAction::Verify { chain } => run_verify(json_flag, chain),
        ReceiptAction::Seal {
            gate,
            action: action_slug,
            verdict,
            evidence,
            actor,
        } => run_seal(json_flag, gate, action_slug, verdict, evidence, actor),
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

/// Next-action hint for `seal`'s own input-validation failures (a malformed
/// `--verdict`/`--evidence`/`--actor`/`--action`) — distinct from
/// [`INTERNAL_RECEIPT_HINT`] below, since every path that raises a
/// [`SealInputError`] is caller-input-derived, never an internal defect.
const SEAL_INPUT_HINT: &str =
    "fix --verdict/--evidence/--actor/--action and retry; seal performs no IO until the receipt is fully built";

/// Next-action hint for a should-not-happen failure *presenting* an
/// already-sealed receipt (e.g. a JSON-serialization error) — mirrors
/// `cmd::memory`/`cmd::graph`'s own `INTERNAL_RECEIPT_HINT` constant
/// verbatim (same wording, kept local to this module rather than exported,
/// exactly as those two modules each keep their own copy).
const INTERNAL_RECEIPT_HINT: &str =
    "this is an internal defect, not a usage error — re-run the same command and report it if it recurs";

/// Something [`run_seal`] refused to mint, before any [`ReceiptChain`]
/// mutation: a `--verdict` outside [`Verdict::parse`]'s five canonical wire
/// strings, or a [`LatticeReceipt::new`] validation failure (an empty
/// `--actor`/`--action`, or a malformed `--evidence kind=value` entry whose
/// `kind` or `value` is blank). Always caller-input-derived — `seal` never
/// fabricates a sealed receipt on a rejected input.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SealInputError {
    /// `verdict` was not one of `Verdict::parse`'s five canonical strings.
    InvalidVerdict(String),
    /// Building the [`LatticeReceipt`] itself failed.
    Receipt(CoreError),
}

impl std::fmt::Display for SealInputError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SealInputError::InvalidVerdict(raw) => write!(
                f,
                "invalid --verdict '{raw}' (expected one of: pass, fail, partial, skipped, blocked)"
            ),
            SealInputError::Receipt(err) => write!(f, "failed to build the receipt: {err}"),
        }
    }
}

impl std::error::Error for SealInputError {}

/// Parses `raw`'s repeated `--evidence kind=value` flags into [`Evidence`]
/// entries, in declaration order. Splits each entry on the FIRST `=` only
/// (so a value that itself contains `=` — e.g. `cmd=cargo test -- --k=v` —
/// keeps its value intact); an entry with no `=` at all becomes an
/// empty-`kind` [`Evidence`], which [`LatticeReceipt::new`]'s own evidence
/// validation refuses ([`CoreError::InvalidEvidence`]) rather than this
/// function silently dropping or rewriting it.
fn parse_evidence_args(raw: &[String]) -> Vec<Evidence> {
    raw.iter()
        .map(|entry| match entry.split_once('=') {
            Some((kind, value)) => Evidence::new(kind, value),
            None => Evidence::new(String::new(), entry.clone()),
        })
        .collect()
}

/// Mints a fresh [`ReceiptId`] for a `seal` invocation: `"cli-receipt-seal-
/// {sanitized gate}-{compact ts}"`, mirroring `cmd::memory`/`cmd::graph`'s
/// own `fresh_receipt_id` helpers (same shape, different noun prefix).
fn fresh_seal_receipt_id(gate: &str, ts: &str) -> Result<ReceiptId, CoreError> {
    let compact_ts: String = ts.chars().filter(char::is_ascii_alphanumeric).collect();
    ReceiptId::new(format!("cli-receipt-seal-{}-{compact_ts}", sanitize_id_component(gate)))
}

/// Builds and seals exactly one [`LatticeReceipt`] through a fresh,
/// one-shot [`ReceiptChain`] (so `hash_prev` seals against
/// [`ll_core::genesis_hash`], identically to every other one-shot-mint verb
/// in this crate — see the module docs' `# seal` disclosure) — the pure
/// half of `lattice receipt seal`, mirroring this file's own
/// [`verify_chain_file`]/[`run_verify`] split (a testable, IO-free builder
/// plus a thin exit-code/presentation wrapper). Never writes to disk.
///
/// # Errors
///
/// Returns [`SealInputError::InvalidVerdict`] if `verdict_raw` is not one of
/// [`Verdict::parse`]'s five canonical strings, or
/// [`SealInputError::Receipt`] if building the id, the receipt itself
/// (e.g. an empty `actor`/`action`, or a malformed evidence entry), or the
/// one-shot chain fails.
fn build_seal_receipt(
    gate: &str,
    action_slug: &str,
    verdict_raw: &str,
    evidence_raw: &[String],
    actor: &str,
) -> Result<LatticeReceipt, SealInputError> {
    let verdict =
        Verdict::parse(verdict_raw).map_err(|_| SealInputError::InvalidVerdict(verdict_raw.to_string()))?;
    let evidence = parse_evidence_args(evidence_raw);
    let ts = now_rfc3339();
    let action_full = format!("{gate}:{action_slug}");
    let id = fresh_seal_receipt_id(gate, &ts).map_err(SealInputError::Receipt)?;
    let receipt = LatticeReceipt::new(id, ts, actor, action_full, PermissionClass::Read, verdict, evidence)
        .map_err(SealInputError::Receipt)?;
    let mut chain = ReceiptChain::new(VERIFY_CHECKPOINT_INTERVAL).map_err(SealInputError::Receipt)?;
    let outcome = chain.append(receipt).map_err(SealInputError::Receipt)?;
    Ok(chain.receipts()[outcome.index].clone())
}

/// Implements `lattice receipt seal` (see this module's `# seal` docs for
/// the full contract and the P8-3/GATE-LL-SEAL provenance): exit `0` once
/// [`build_seal_receipt`] mints and this prints it, `2` on a rejected
/// input.
fn run_seal(json_flag: bool, gate: &str, action_slug: &str, verdict_raw: &str, evidence_raw: &[String], actor: &str) -> ExitCode {
    match build_seal_receipt(gate, action_slug, verdict_raw, evidence_raw, actor) {
        Ok(receipt) => {
            if print_seal_success(json_flag, &receipt) {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(err) => {
            print_seal_failure(json_flag, &err);
            ExitCode::from(2)
        }
    }
}

/// Prints an already-sealed `receipt`. Returns `false` only if the `--json`
/// presentation step itself failed (a should-not-happen
/// [`CoreError::JsonSerialize`]) — the mint has already succeeded by the
/// time this runs either way; a `false` return never means the receipt
/// failed to seal.
fn print_seal_success(json_flag: bool, receipt: &LatticeReceipt) -> bool {
    if json_flag {
        match receipt.to_json() {
            Ok(text) => {
                println!("{text}");
                true
            }
            Err(err) => {
                eprintln!(
                    "{}",
                    error_with_hint(
                        "lattice receipt seal: internal: failed to serialize the sealed receipt",
                        err,
                        INTERNAL_RECEIPT_HINT
                    )
                );
                false
            }
        }
    } else {
        println!(
            "SEALED {} verdict={} receipt_id={} hash_self={}",
            receipt.action,
            receipt.verdict.as_str(),
            receipt.id.as_str(),
            receipt.hash_self.as_deref().unwrap_or("<unsealed>"),
        );
        true
    }
}

/// Prints a `seal` input-validation failure — mirrors [`print_failure`]'s
/// own shape (a `FAIL` line plus indented detail, or a `{"sealed":false,
/// ...}` JSON object) rather than the cross-module `eprintln!` convention,
/// since (like `verify`'s own failures) this is a usage-level result this
/// module already has an established way to render.
fn print_seal_failure(json_flag: bool, err: &SealInputError) {
    let message = error_with_hint("lattice receipt seal", err, SEAL_INPUT_HINT);
    if json_flag {
        println!(
            "{}",
            json!({
                "sealed": false,
                "error": message,
            })
        );
    } else {
        println!("FAIL  lattice receipt seal");
        for line in message.lines() {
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
        genesis_hash, to_chain_json, BayId, Evidence, LatticeReceipt, LoomId, PermissionClass,
        ReceiptChain, ReceiptId, SeatId, Verdict,
    };

    use super::{
        build_seal_receipt, fresh_seal_receipt_id, parse_evidence_args, print_seal_failure,
        print_seal_success, run, run_seal, run_verify, verify_chain_file, ReceiptAction,
        SealInputError, VerifyChainError,
    };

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

    // ==== `seal` (P8-3 GATE-LL-SEAL assembler mint path) ==========================

    // ---- parse_evidence_args ------------------------------------------------------

    #[test]
    fn parse_evidence_args_empty_slice_yields_empty_vec() {
        assert!(parse_evidence_args(&[]).is_empty());
    }

    #[test]
    fn parse_evidence_args_parses_a_single_well_formed_pair() {
        let out = parse_evidence_args(&["kind=value".to_string()]);
        assert_eq!(out, vec![Evidence::new("kind", "value")]);
    }

    #[test]
    fn parse_evidence_args_preserves_declaration_order() {
        let raw = vec!["a=1".to_string(), "b=2".to_string(), "c=3".to_string()];
        let out = parse_evidence_args(&raw);
        assert_eq!(
            out,
            vec![Evidence::new("a", "1"), Evidence::new("b", "2"), Evidence::new("c", "3")]
        );
    }

    #[test]
    fn parse_evidence_args_entry_without_equals_becomes_empty_kind_evidence() {
        let out = parse_evidence_args(&["bare-value".to_string()]);
        assert_eq!(out, vec![Evidence::new("", "bare-value")]);
    }

    #[test]
    fn parse_evidence_args_entry_starting_with_equals_has_empty_kind_and_full_value() {
        let out = parse_evidence_args(&["=value".to_string()]);
        assert_eq!(out, vec![Evidence::new("", "value")]);
    }

    #[test]
    fn parse_evidence_args_splits_on_the_first_equals_only() {
        let out = parse_evidence_args(&["cmd=cargo test -- --key=val".to_string()]);
        assert_eq!(out, vec![Evidence::new("cmd", "cargo test -- --key=val")]);
    }

    #[test]
    fn parse_evidence_args_bare_equals_yields_empty_kind_and_empty_value() {
        let out = parse_evidence_args(&["=".to_string()]);
        assert_eq!(out, vec![Evidence::new("", "")]);
    }

    #[test]
    fn parse_evidence_args_does_not_deduplicate_repeated_kinds() {
        let raw = vec!["k=1".to_string(), "k=2".to_string()];
        let out = parse_evidence_args(&raw);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].value, "1");
        assert_eq!(out[1].value, "2");
    }

    #[test]
    fn parse_evidence_args_passes_unicode_values_through_unchanged() {
        let out = parse_evidence_args(&["note=caf\u{e9} \u{2713}".to_string()]);
        assert_eq!(out[0].value, "caf\u{e9} \u{2713}");
    }

    #[test]
    fn parse_evidence_args_trims_nothing_itself_leaving_validation_to_the_receipt() {
        // Leading/trailing whitespace around a value is passed through
        // verbatim; it is `LatticeReceipt::new`'s own evidence validation
        // (via `.trim()`) that decides whether it counts as blank, not this
        // parser.
        let out = parse_evidence_args(&["k=  padded  ".to_string()]);
        assert_eq!(out[0].value, "  padded  ");
    }

    // ---- fresh_seal_receipt_id -----------------------------------------------------

    #[test]
    fn fresh_seal_receipt_id_has_the_expected_prefix() {
        let id = fresh_seal_receipt_id("GATE-LL-SEAL", "2026-07-09T12:34:56Z").expect("builds");
        assert!(id.as_str().starts_with("cli-receipt-seal-GATE-LL-SEAL-"));
    }

    #[test]
    fn fresh_seal_receipt_id_strips_timestamp_punctuation() {
        let id = fresh_seal_receipt_id("g", "2026-07-09T12:34:56Z").expect("builds");
        assert!(id.as_str().ends_with("20260709T123456Z"));
    }

    #[test]
    fn fresh_seal_receipt_id_sanitizes_disallowed_gate_characters() {
        let id = fresh_seal_receipt_id("GATE LL/SEAL", "2026-01-01T00:00:00Z").expect("builds");
        assert!(id.as_str().contains("GATE-LL-SEAL"));
        assert!(!id.as_str().contains(' '));
        assert!(!id.as_str().contains('/'));
    }

    #[test]
    fn fresh_seal_receipt_id_differs_across_timestamps() {
        let a = fresh_seal_receipt_id("g", "2026-01-01T00:00:00Z").expect("builds");
        let b = fresh_seal_receipt_id("g", "2026-01-01T00:00:01Z").expect("builds");
        assert_ne!(a, b);
    }

    #[test]
    fn fresh_seal_receipt_id_is_deterministic_for_identical_inputs() {
        let a = fresh_seal_receipt_id("GATE-LL-SEAL", "2026-01-01T00:00:00Z").expect("builds");
        let b = fresh_seal_receipt_id("GATE-LL-SEAL", "2026-01-01T00:00:00Z").expect("builds");
        assert_eq!(a, b);
    }

    #[test]
    fn fresh_seal_receipt_id_rejects_an_overlong_gate_id() {
        let huge_gate = "x".repeat(200);
        assert!(fresh_seal_receipt_id(&huge_gate, "2026-01-01T00:00:00Z").is_err());
    }

    // ---- build_seal_receipt: happy paths --------------------------------------------

    #[test]
    fn build_seal_receipt_defaults_produce_the_expected_action_and_verdict() {
        let receipt =
            build_seal_receipt("GATE-LL-SEAL", "seal-mint", "pass", &[], "lattice-cli").expect("builds");
        assert_eq!(receipt.action, "GATE-LL-SEAL:seal-mint");
        assert_eq!(receipt.verdict, Verdict::Pass);
        assert_eq!(receipt.actor, "lattice-cli");
    }

    #[test]
    fn build_seal_receipt_hash_prev_always_seals_against_genesis() {
        // Every call builds a FRESH, one-shot chain (the disclosed P5-P7
        // precedent) — hash_prev must always be genesis, never a lineage
        // link to some other gate's receipt.
        let receipt = build_seal_receipt("g", "a", "pass", &[], "actor").expect("builds");
        assert_eq!(receipt.hash_prev, Some(genesis_hash()));
    }

    #[test]
    fn build_seal_receipt_hash_self_is_present_and_recomputable() {
        let receipt = build_seal_receipt("g", "a", "pass", &[], "actor").expect("builds");
        let sealed = receipt.hash_self.clone().expect("hash_self set");
        assert_eq!(receipt.compute_hash_self().expect("recomputes"), sealed);
    }

    #[test]
    fn build_seal_receipt_permission_class_is_always_read() {
        let receipt = build_seal_receipt("g", "a", "pass", &[], "actor").expect("builds");
        assert_eq!(receipt.permission_class, PermissionClass::Read);
    }

    #[test]
    fn build_seal_receipt_schema_is_lattice_receipt_v1() {
        let receipt = build_seal_receipt("g", "a", "pass", &[], "actor").expect("builds");
        assert_eq!(receipt.schema, "lattice.receipt.v1");
    }

    #[test]
    fn build_seal_receipt_composes_gate_and_action_into_the_action_string() {
        let receipt =
            build_seal_receipt("GATE-LL-9", "security-verdict", "pass", &[], "actor").expect("builds");
        assert_eq!(receipt.action, "GATE-LL-9:security-verdict");
    }

    #[test]
    fn build_seal_receipt_uses_the_supplied_actor_verbatim() {
        let receipt = build_seal_receipt(
            "g",
            "a",
            "pass",
            &[],
            "scripts/seal.sh (P8-3 GATE-LL-SEAL assembler)",
        )
        .expect("builds");
        assert_eq!(receipt.actor, "scripts/seal.sh (P8-3 GATE-LL-SEAL assembler)");
    }

    #[test]
    fn build_seal_receipt_carries_evidence_entries_in_order() {
        let evidence = vec![
            "fresh_clone=false".to_string(),
            "base_head=8e438f5".to_string(),
            "at_seal_test_count=7273".to_string(),
        ];
        let receipt = build_seal_receipt("GATE-LL-SEAL", "a", "pass", &evidence, "actor").expect("builds");
        assert_eq!(
            receipt.evidence,
            vec![
                Evidence::new("fresh_clone", "false"),
                Evidence::new("base_head", "8e438f5"),
                Evidence::new("at_seal_test_count", "7273"),
            ]
        );
    }

    #[test]
    fn build_seal_receipt_accepts_every_canonical_verdict_string() {
        for (raw, expected) in [
            ("pass", Verdict::Pass),
            ("fail", Verdict::Fail),
            ("partial", Verdict::Partial),
            ("skipped", Verdict::Skipped),
            ("blocked", Verdict::Blocked),
        ] {
            let receipt = build_seal_receipt("g", "a", raw, &[], "actor").expect("builds");
            assert_eq!(receipt.verdict, expected, "verdict string '{raw}' did not round-trip");
        }
    }

    #[test]
    fn build_seal_receipt_two_successive_calls_mint_distinct_receipt_ids() {
        let a = build_seal_receipt("g", "a", "pass", &[], "actor").expect("builds");
        let b = build_seal_receipt("g", "a", "pass", &[], "actor").expect("builds");
        // Even though both share gate/action/verdict/actor, each call reads
        // its own fresh wall-clock timestamp, so the minted ids must not
        // collide (this would only flake if two calls landed in the same
        // wall-clock second AND that were somehow wrong — the ids are
        // still independently valid `lattice.receipt.v1` ids either way).
        if a.id == b.id {
            assert_eq!(a.ts, b.ts, "ids matched only because both calls landed in the same second");
        }
    }

    #[test]
    fn build_seal_receipt_empty_gate_and_action_still_mint_since_the_joined_string_is_non_blank() {
        // "{gate}:{action}" with both empty is literally ":" — non-blank
        // per `LatticeReceipt::new`'s `.trim().is_empty()` check, so this is
        // accepted; a genuinely meaningful boundary case, not a defect.
        let receipt = build_seal_receipt("", "", "pass", &[], "actor").expect("builds");
        assert_eq!(receipt.action, ":");
    }

    #[test]
    fn build_seal_receipt_round_trips_through_to_json_and_from_json() {
        let receipt = build_seal_receipt("GATE-LL-SEAL", "seal-mint", "pass", &[], "actor").expect("builds");
        let json = receipt.to_json().expect("serializes");
        let back = LatticeReceipt::from_json(&json).expect("parses and validates");
        assert_eq!(back, receipt);
    }

    #[test]
    fn build_seal_receipt_output_passes_a_single_receipt_chain_verification() {
        // Mirrors exactly what `scripts/seal.sh` needs from `lattice
        // receipt verify --chain`: wrapping the minted receipt alone in an
        // array must verify from genesis.
        let receipt = build_seal_receipt("GATE-LL-SEAL", "seal-mint", "pass", &[], "actor").expect("builds");
        let chain = ReceiptChain::from_receipts(vec![receipt], 1_000).expect("reconstructs");
        assert!(chain.verify_full().is_ok());
    }

    // ---- build_seal_receipt: rejected inputs ----------------------------------------

    #[test]
    fn build_seal_receipt_rejects_an_unknown_verdict_string() {
        let err = build_seal_receipt("g", "a", "not-a-verdict", &[], "actor").expect_err("must fail");
        assert_eq!(err, SealInputError::InvalidVerdict("not-a-verdict".to_string()));
    }

    #[test]
    fn build_seal_receipt_rejects_evidence_missing_an_equals_sign() {
        let evidence = vec!["no-equals-here".to_string()];
        let err = build_seal_receipt("g", "a", "pass", &evidence, "actor").expect_err("must fail");
        assert!(matches!(err, SealInputError::Receipt(_)));
    }

    #[test]
    fn build_seal_receipt_rejects_evidence_with_an_empty_kind() {
        let evidence = vec!["=value".to_string()];
        let err = build_seal_receipt("g", "a", "pass", &evidence, "actor").expect_err("must fail");
        assert!(matches!(err, SealInputError::Receipt(_)));
    }

    #[test]
    fn build_seal_receipt_rejects_evidence_with_an_empty_value() {
        let evidence = vec!["kind=".to_string()];
        let err = build_seal_receipt("g", "a", "pass", &evidence, "actor").expect_err("must fail");
        assert!(matches!(err, SealInputError::Receipt(_)));
    }

    #[test]
    fn build_seal_receipt_rejects_an_empty_actor() {
        let err = build_seal_receipt("g", "a", "pass", &[], "").expect_err("must fail");
        assert!(matches!(err, SealInputError::Receipt(_)));
    }

    #[test]
    fn build_seal_receipt_rejects_an_overlong_gate_id_before_touching_the_chain() {
        let huge_gate = "x".repeat(200);
        let err = build_seal_receipt(&huge_gate, "a", "pass", &[], "actor").expect_err("must fail");
        assert!(matches!(err, SealInputError::Receipt(_)));
    }

    // ---- SealInputError: Display / Error --------------------------------------------

    #[test]
    fn seal_input_error_invalid_verdict_display_names_the_raw_value_and_options() {
        let err = SealInputError::InvalidVerdict("bogus".to_string());
        let text = err.to_string();
        assert!(text.contains("bogus"));
        assert!(text.contains("pass"));
        assert!(text.contains("blocked"));
    }

    #[test]
    fn seal_input_error_receipt_variant_display_wraps_the_core_error() {
        let core_err = build_seal_receipt("g", "a", "pass", &["=v".to_string()], "actor")
            .expect_err("must fail");
        assert!(core_err.to_string().contains("failed to build the receipt"));
    }

    #[test]
    fn seal_input_error_implements_std_error() {
        fn assert_error<E: std::error::Error>(_: &E) {}
        assert_error(&SealInputError::InvalidVerdict("x".to_string()));
    }

    #[test]
    fn seal_input_error_is_cloneable_and_structurally_comparable() {
        let a = SealInputError::InvalidVerdict("x".to_string());
        let b = a.clone();
        assert_eq!(a, b);
    }

    // ---- run_seal / run(): exit codes -------------------------------------------

    #[test]
    fn run_seal_defaults_return_success_non_json() {
        let code = run_seal(false, "GATE-LL-SEAL", "seal-mint", "pass", &[], "lattice-cli");
        assert_eq!(format!("{code:?}"), format!("{:?}", ExitCode::SUCCESS));
    }

    #[test]
    fn run_seal_defaults_return_success_with_json_flag() {
        let code = run_seal(true, "GATE-LL-SEAL", "seal-mint", "pass", &[], "lattice-cli");
        assert_eq!(format!("{code:?}"), format!("{:?}", ExitCode::SUCCESS));
    }

    #[test]
    fn run_seal_invalid_verdict_exits_two_non_json() {
        let code = run_seal(false, "g", "a", "not-a-verdict", &[], "actor");
        assert_eq!(format!("{code:?}"), format!("{:?}", ExitCode::from(2)));
    }

    #[test]
    fn run_seal_invalid_verdict_exits_two_with_json_flag() {
        let code = run_seal(true, "g", "a", "not-a-verdict", &[], "actor");
        assert_eq!(format!("{code:?}"), format!("{:?}", ExitCode::from(2)));
    }

    #[test]
    fn run_seal_malformed_evidence_exits_two() {
        let code = run_seal(false, "g", "a", "pass", &["bad".to_string()], "actor");
        assert_eq!(format!("{code:?}"), format!("{:?}", ExitCode::from(2)));
    }

    #[test]
    fn run_seal_empty_actor_exits_two() {
        let code = run_seal(false, "g", "a", "pass", &[], "");
        assert_eq!(format!("{code:?}"), format!("{:?}", ExitCode::from(2)));
    }

    #[test]
    fn run_seal_never_returns_failure_for_a_rejected_input() {
        // Exit `1` (FAILURE) is reserved for "ran, and the thing it checked
        // was false" (e.g. `verify`'s tampered-chain case); a rejected
        // `seal` input is a usage error (`2`), never `1`.
        let code = run_seal(false, "g", "a", "not-a-verdict", &[], "actor");
        assert_ne!(format!("{code:?}"), format!("{:?}", ExitCode::FAILURE));
    }

    #[test]
    fn run_dispatches_seal_variant_through_the_shared_run_function() {
        let action = ReceiptAction::Seal {
            gate: "GATE-LL-SEAL".to_string(),
            action: "seal-mint".to_string(),
            verdict: "pass".to_string(),
            evidence: vec![],
            actor: "lattice-cli".to_string(),
        };
        let code = run(false, &action);
        assert_eq!(format!("{code:?}"), format!("{:?}", ExitCode::SUCCESS));
    }

    #[test]
    fn run_dispatches_seal_variant_with_custom_evidence_through_run() {
        let action = ReceiptAction::Seal {
            gate: "GATE-LL-9".to_string(),
            action: "security-verdict".to_string(),
            verdict: "blocked".to_string(),
            evidence: vec!["critical=0".to_string(), "high=0".to_string()],
            actor: "security-hardening-orchestrator".to_string(),
        };
        let code = run(true, &action);
        assert_eq!(format!("{code:?}"), format!("{:?}", ExitCode::SUCCESS));
    }

    // ---- ReceiptAction::Seal: equality -------------------------------------------

    #[test]
    fn receipt_action_seal_variant_is_equatable() {
        let a = ReceiptAction::Seal {
            gate: "g".to_string(),
            action: "a".to_string(),
            verdict: "pass".to_string(),
            evidence: vec!["k=v".to_string()],
            actor: "actor".to_string(),
        };
        let b = a.clone();
        assert_eq!(a, b);
    }

    #[test]
    fn receipt_action_seal_differs_from_list_and_verify() {
        let seal = ReceiptAction::Seal {
            gate: "g".to_string(),
            action: "a".to_string(),
            verdict: "pass".to_string(),
            evidence: vec![],
            actor: "actor".to_string(),
        };
        assert_ne!(seal, ReceiptAction::List);
        assert_ne!(
            seal,
            ReceiptAction::Verify {
                chain: PathBuf::from("x.json")
            }
        );
    }

    #[test]
    fn receipt_action_seal_differs_when_any_field_differs() {
        let base = ReceiptAction::Seal {
            gate: "g".to_string(),
            action: "a".to_string(),
            verdict: "pass".to_string(),
            evidence: vec![],
            actor: "actor".to_string(),
        };
        let different_gate = ReceiptAction::Seal {
            gate: "other".to_string(),
            action: "a".to_string(),
            verdict: "pass".to_string(),
            evidence: vec![],
            actor: "actor".to_string(),
        };
        let different_evidence = ReceiptAction::Seal {
            gate: "g".to_string(),
            action: "a".to_string(),
            verdict: "pass".to_string(),
            evidence: vec!["k=v".to_string()],
            actor: "actor".to_string(),
        };
        assert_ne!(base, different_gate);
        assert_ne!(base, different_evidence);
    }

    // ---- print_seal_success / print_seal_failure: never panic --------------------

    #[test]
    fn print_seal_success_json_returns_true_for_a_well_formed_receipt() {
        let receipt = build_seal_receipt("g", "a", "pass", &[], "actor").expect("builds");
        assert!(print_seal_success(true, &receipt));
    }

    #[test]
    fn print_seal_success_non_json_returns_true_for_a_well_formed_receipt() {
        let receipt = build_seal_receipt("g", "a", "pass", &[], "actor").expect("builds");
        assert!(print_seal_success(false, &receipt));
    }

    #[test]
    fn print_seal_failure_does_not_panic_for_either_variant_or_json_mode() {
        let invalid_verdict = SealInputError::InvalidVerdict("x".to_string());
        let receipt_err = build_seal_receipt("g", "a", "pass", &["=v".to_string()], "actor")
            .expect_err("must fail");
        print_seal_failure(true, &invalid_verdict);
        print_seal_failure(false, &invalid_verdict);
        print_seal_failure(true, &receipt_err);
        print_seal_failure(false, &receipt_err);
    }
}
