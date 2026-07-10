//! `lattice fabric <verb>` — the P5/T5.5 fabric pattern-provenance noun
//! (`P5_OPS_SUBSTRATES_SCHEMATICS_LL20260707.md` §5/§6,
//! `SPEC_p5-ops-resolutions_LL20260707.md` §3's pinned grammar: `lattice
//! fabric status | patterns | show <p> --hash | run <p> --input <F>
//! [--dry-run] --receipt | pack | audit --pinned`). Backs
//! `scripts/gate-fabric-pattern.sh`'s `ll_try_lattice fabric status` /
//! `ll_try_lattice fabric run "$pattern" --input "$input" --dry-run`
//! delegations (F3-owned; that script is out of this fiber's file lease).
//!
//! Like `cmd::just`/`cmd::runbook`, this noun never touches the daemon: it
//! composes [`ll_fabric::store::FabricStore`]'s already-sealed inventory/
//! pin/dry-run/run API directly over `.lattice/fabric/patterns` (the fixed
//! custom-pattern directory `ll-fabric`'s own docs name), resolved relative
//! to the current working directory (never a global `chdir` — every
//! internal helper below takes an explicit `base_dir`, so this module's own
//! tests drive real temp directories without ever touching the process-wide
//! current directory a parallel `cargo test` run shares across every other
//! test in this binary).
//!
//! # No live model wiring at this layer
//!
//! `run` without `--dry-run` needs SOME [`ll_fabric::ModelInvoker`] to
//! actually invoke; `ll-cli` has no live LLM client (law 7: no new external
//! dep, and a live network call belongs to a later, out-of-this-fiber's-
//! lease integration). [`EchoModel`] is an honestly-labeled (`model_id() ==
//! "cli-echo-v1"`, never claiming to be a real model), deterministic
//! placeholder invoker that keeps the receipt-minting plumbing fully wired
//! end to end until a live model integration lands.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Subcommand;
use ll_core::ReceiptChain;
use ll_fabric::store::{receipt_meta, FabricStore};
use ll_fabric::{content_hash, resolve, ModelError, ModelInvoker, Pattern, PinStatus, RunContext};

use crate::timeutil::{now_rfc3339, sanitize_id_component};

/// The actor every receipt this noun mints records.
const CLI_ACTOR: &str = "lattice-cli";

/// The [`ReceiptChain`] checkpoint interval this noun's one-shot chains use.
const CHECKPOINT_INTERVAL: usize = 1_000_000;

/// Exit code for a usage/IO error (unreadable input file, unknown pattern
/// name).
const USAGE_ERROR_EXIT_CODE: u8 = 2;

/// The fixed custom-pattern directory `ll-fabric`'s own docs name
/// (`.lattice/fabric/patterns`), relative to a base directory — no `--dir`
/// override exists at this layer (out of the pinned grammar's scope).
const PATTERNS_DIR: &str = ".lattice/fabric/patterns";

/// The largest `--input` file [`run_run`] will even attempt to read, in
/// bytes, checked via [`std::fs::metadata`] BEFORE the file is ever read
/// into memory (P3-ratified "cap sizes" law).
///
/// Unlike the small, fixed-shape TOML/JSON configs capped at 256 KiB
/// elsewhere in this workspace, a fabric pattern's `--input` is arbitrary
/// caller-supplied document/transcript text with no natural small size —
/// `10_485_760` (10 MiB) is chosen as a generous-but-bounded ceiling: large
/// enough for any realistic single-document model input, while still
/// making the worst-case read attacker-bounded, not attacker-sized.
const MAX_RUN_INPUT_BYTES: u64 = 10 * 1024 * 1024;

/// `lattice fabric <verb>`.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum FabricAction {
    /// Report the pattern inventory + pin-set sizes.
    Status,
    /// List every pattern and its resolved pin status.
    Patterns,
    /// Show one pattern's content-hash (`--hash`) or full summary.
    Show {
        /// The pattern name.
        pattern: String,
        /// Print only the content-hash (no pin-state summary line).
        #[arg(long)]
        hash: bool,
    },
    /// Run (or, with `--dry-run`, plan) one pattern against an input file.
    Run {
        /// The pattern name.
        pattern: String,
        /// The input file to run the pattern against.
        #[arg(long)]
        input: PathBuf,
        /// Render the plan only: no model call, no receipt minted (the
        /// gate-context law: an unpinned/drifted pattern is refused here as
        /// a scanner defect, never a warning).
        #[arg(long)]
        dry_run: bool,
        /// Confirms a non-dry-run call may actually invoke the (placeholder)
        /// model and mint a receipt.
        #[arg(long)]
        receipt: bool,
    },
    /// Print a reproducible pack manifest (`{pattern, content_hash}` per
    /// entry) for the whole inventory. Read-only: never writes to disk.
    Pack,
    /// Audit every pattern's pin status. With `--pinned`, treats every
    /// pattern as a gate-context check (unpinned/drifted patterns fail the
    /// audit, exit non-zero); without it, reports informationally only.
    Audit {
        /// Require every pattern to be pinned (gate-context semantics).
        #[arg(long)]
        pinned: bool,
    },
}

/// The CLI's placeholder [`ModelInvoker`] until a live model integration
/// lands (see the module docs). Deterministic and honestly labeled — never
/// claims to have made a real network call.
struct EchoModel;

impl ModelInvoker for EchoModel {
    fn model_id(&self) -> &'static str {
        "cli-echo-v1"
    }

    fn invoke(&self, pattern: &Pattern, input: &[u8]) -> Result<Vec<u8>, ModelError> {
        Ok(format!("echo::{}::{}", pattern.name(), content_hash(input)).into_bytes())
    }
}

fn load_store(base_dir: &Path) -> Result<FabricStore, String> {
    let dir = base_dir.join(PATTERNS_DIR);
    FabricStore::load(&dir).map_err(|err| format!("failed to load '{}': {err}", dir.display()))
}

fn pin_state_label(status: &PinStatus) -> &'static str {
    match status {
        PinStatus::Pinned { .. } => "pinned",
        PinStatus::Unpinned { .. } => "unpinned",
        PinStatus::Drifted { .. } => "drifted",
    }
}

/// Runs `lattice fabric <verb>` against `.lattice/fabric/patterns` under the
/// current working directory.
#[must_use]
pub fn run(action: FabricAction) -> ExitCode {
    run_with_dir(Path::new("."), action)
}

/// The base-directory-parameterized implementation every public [`run`] call
/// and this module's own hermetic tests share (see the module docs' "no
/// global chdir" note).
fn run_with_dir(base_dir: &Path, action: FabricAction) -> ExitCode {
    match action {
        FabricAction::Status => run_status(base_dir),
        FabricAction::Patterns => run_patterns(base_dir),
        FabricAction::Show { pattern, hash } => run_show(base_dir, &pattern, hash),
        FabricAction::Run { pattern, input, dry_run, receipt } => run_run(base_dir, &pattern, &input, dry_run, receipt),
        FabricAction::Pack => run_pack(base_dir),
        FabricAction::Audit { pinned } => run_audit(base_dir, pinned),
    }
}

fn run_status(base_dir: &Path) -> ExitCode {
    let store = match load_store(base_dir) {
        Ok(store) => store,
        Err(err) => {
            eprintln!("lattice fabric status: {err}");
            return ExitCode::from(USAGE_ERROR_EXIT_CODE);
        }
    };
    println!(
        "{} pattern(s) under '{PATTERNS_DIR}', {} pin(s) recorded",
        store.inventory().len(),
        store.pins().len()
    );
    ExitCode::SUCCESS
}

fn run_patterns(base_dir: &Path) -> ExitCode {
    let store = match load_store(base_dir) {
        Ok(store) => store,
        Err(err) => {
            eprintln!("lattice fabric patterns: {err}");
            return ExitCode::from(USAGE_ERROR_EXIT_CODE);
        }
    };
    for pattern in store.inventory().patterns() {
        let status = resolve(pattern, store.pins());
        println!("{}: {} ({})", pattern.name(), pin_state_label(&status), status.hash());
    }
    println!("{} pattern(s) total", store.inventory().len());
    ExitCode::SUCCESS
}

fn run_show(base_dir: &Path, pattern_name: &str, hash_only: bool) -> ExitCode {
    let store = match load_store(base_dir) {
        Ok(store) => store,
        Err(err) => {
            eprintln!("lattice fabric show: {err}");
            return ExitCode::from(USAGE_ERROR_EXIT_CODE);
        }
    };
    let Some(pattern) = store.pattern(pattern_name) else {
        eprintln!("lattice fabric show: pattern '{pattern_name}' is not present in the loaded inventory");
        return ExitCode::from(USAGE_ERROR_EXIT_CODE);
    };
    if hash_only {
        println!("{}", pattern.content_hash());
        return ExitCode::SUCCESS;
    }
    let status = resolve(pattern, store.pins());
    println!("pattern: {}", pattern.name());
    println!("content_hash: {}", pattern.content_hash());
    println!("pin_state: {}", pin_state_label(&status));
    ExitCode::SUCCESS
}

fn run_run(base_dir: &Path, pattern_name: &str, input_path: &Path, dry_run: bool, receipt: bool) -> ExitCode {
    let store = match load_store(base_dir) {
        Ok(store) => store,
        Err(err) => {
            eprintln!("lattice fabric run: {err}");
            return ExitCode::from(USAGE_ERROR_EXIT_CODE);
        }
    };
    let metadata = match std::fs::metadata(input_path) {
        Ok(metadata) => metadata,
        Err(err) => {
            eprintln!("lattice fabric run: failed to read input file '{}': {err}", input_path.display());
            return ExitCode::from(USAGE_ERROR_EXIT_CODE);
        }
    };
    if metadata.len() > MAX_RUN_INPUT_BYTES {
        eprintln!(
            "lattice fabric run: input file '{}' is {} bytes, exceeding the {}-byte cap",
            input_path.display(),
            metadata.len(),
            MAX_RUN_INPUT_BYTES
        );
        return ExitCode::from(USAGE_ERROR_EXIT_CODE);
    }
    let input = match std::fs::read(input_path) {
        Ok(bytes) => bytes,
        Err(err) => {
            eprintln!("lattice fabric run: failed to read input file '{}': {err}", input_path.display());
            return ExitCode::from(USAGE_ERROR_EXIT_CODE);
        }
    };

    if dry_run {
        return match store.dry_run(pattern_name, RunContext::Gate, &input) {
            Ok(plan) => {
                println!(
                    "PLAN pattern={} pin_state={} input_hash={}",
                    plan.pattern,
                    pin_state_label(&plan.pin_status),
                    plan.input_hash
                );
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("lattice fabric run --dry-run: {err}");
                ExitCode::FAILURE
            }
        };
    }

    if !receipt {
        println!("PREVIEW pattern='{pattern_name}' -- pass --receipt (without --dry-run) to actually invoke the model and mint a receipt");
        return ExitCode::SUCCESS;
    }

    let ts = now_rfc3339();
    let compact_ts: String = ts.chars().filter(char::is_ascii_alphanumeric).collect();
    let receipt_meta = match receipt_meta(&format!("cli-fabric-run-{}-{compact_ts}", sanitize_id_component(pattern_name)), ts, CLI_ACTOR) {
        Ok(meta) => meta,
        Err(err) => {
            eprintln!("lattice fabric run: internal: failed to build receipt metadata: {err}");
            return ExitCode::FAILURE;
        }
    };
    let mut chain = match ReceiptChain::new(CHECKPOINT_INTERVAL) {
        Ok(chain) => chain,
        Err(err) => {
            eprintln!("lattice fabric run: internal: failed to build a receipt chain: {err}");
            return ExitCode::FAILURE;
        }
    };
    match store.run(pattern_name, RunContext::Advisory, &input, &EchoModel, &mut chain, receipt_meta) {
        Ok(outcome) => {
            println!(
                "RAN pattern={} model={} provenance={} receipt={}",
                outcome.provenance.pattern,
                outcome.provenance.model,
                outcome.provenance.provenance,
                chain.receipts()[outcome.receipt_index].id.as_str(),
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("lattice fabric run: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run_pack(base_dir: &Path) -> ExitCode {
    let store = match load_store(base_dir) {
        Ok(store) => store,
        Err(err) => {
            eprintln!("lattice fabric pack: {err}");
            return ExitCode::from(USAGE_ERROR_EXIT_CODE);
        }
    };
    println!("[pack]");
    for pattern in store.inventory().patterns() {
        println!("{} = \"{}\"", pattern.name(), pattern.content_hash());
    }
    println!("# {} pattern(s), read-only snapshot -- never written to disk", store.inventory().len());
    ExitCode::SUCCESS
}

fn run_audit(base_dir: &Path, pinned: bool) -> ExitCode {
    let store = match load_store(base_dir) {
        Ok(store) => store,
        Err(err) => {
            eprintln!("lattice fabric audit: {err}");
            return ExitCode::from(USAGE_ERROR_EXIT_CODE);
        }
    };
    let context = if pinned { RunContext::Gate } else { RunContext::Advisory };
    let mut any_failed = false;
    for name in store.inventory().names() {
        match store.gate_check(name, context) {
            Ok(status) => println!("PASS  {name}: {}", pin_state_label(&status)),
            Err(err) => {
                println!("FAIL  {name}: {err}");
                any_failed = true;
            }
        }
    }
    if any_failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{run_with_dir, FabricAction, EchoModel, MAX_RUN_INPUT_BYTES, USAGE_ERROR_EXIT_CODE};
    use ll_fabric::{ModelInvoker, Pattern};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn scratch_dir(label: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("ll-cli-cmd-fabric-test-{label}-{n}-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("create scratch dir");
        dir
    }

    fn write_pattern(root: &std::path::Path, name: &str, body: &str) {
        let dir = root.join(".lattice").join("fabric").join("patterns");
        fs::create_dir_all(&dir).expect("create patterns dir");
        fs::write(dir.join(format!("{name}.pattern.md")), body).expect("write pattern");
    }

    fn write_pins(root: &std::path::Path, pattern: &str, hash: &str) {
        let dir = root.join(".lattice").join("fabric").join("patterns");
        fs::create_dir_all(&dir).expect("create patterns dir");
        fs::write(dir.join("pins.toml"), format!("[pins]\n{pattern} = \"{hash}\"\n")).expect("write pins");
    }

    fn code_str(code: std::process::ExitCode) -> String {
        format!("{code:?}")
    }

    fn success() -> String {
        code_str(std::process::ExitCode::SUCCESS)
    }

    fn failure() -> String {
        code_str(std::process::ExitCode::FAILURE)
    }

    fn usage_error() -> String {
        code_str(std::process::ExitCode::from(USAGE_ERROR_EXIT_CODE))
    }

    // ---- EchoModel ----------------------------------------------------------------

    #[test]
    fn echo_model_id_is_honestly_labeled_never_a_real_model_name() {
        assert_eq!(EchoModel.model_id(), "cli-echo-v1");
    }

    #[test]
    fn echo_model_invoke_is_deterministic() {
        let pattern = Pattern::new("p", "body").expect("valid");
        let a = EchoModel.invoke(&pattern, b"input").expect("invokes");
        let b = EchoModel.invoke(&pattern, b"input").expect("invokes");
        assert_eq!(a, b);
    }

    #[test]
    fn echo_model_invoke_differs_for_different_input() {
        let pattern = Pattern::new("p", "body").expect("valid");
        let a = EchoModel.invoke(&pattern, b"input-a").expect("invokes");
        let b = EchoModel.invoke(&pattern, b"input-b").expect("invokes");
        assert_ne!(a, b);
    }

    #[test]
    fn echo_model_invoke_names_the_pattern_in_its_output() {
        let pattern = Pattern::new("summarize", "body").expect("valid");
        let output = EchoModel.invoke(&pattern, b"x").expect("invokes");
        assert!(String::from_utf8_lossy(&output).contains("summarize"));
    }

    // ---- status ---------------------------------------------------------------

    #[test]
    fn status_succeeds_over_an_empty_patterns_dir() {
        let root = scratch_dir("status-empty");
        let code = run_with_dir(&root, FabricAction::Status);
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn status_succeeds_with_patterns_present() {
        let root = scratch_dir("status-populated");
        write_pattern(&root, "summarize", "Summarize the input.");
        let code = run_with_dir(&root, FabricAction::Status);
        assert_eq!(code_str(code), success());
    }

    // ---- patterns ---------------------------------------------------------------

    #[test]
    fn patterns_lists_every_loaded_pattern() {
        let root = scratch_dir("patterns-list");
        write_pattern(&root, "summarize", "Summarize.");
        write_pattern(&root, "extract_wisdom", "Extract wisdom.");
        let code = run_with_dir(&root, FabricAction::Patterns);
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn patterns_succeeds_over_an_empty_inventory() {
        let root = scratch_dir("patterns-empty");
        let code = run_with_dir(&root, FabricAction::Patterns);
        assert_eq!(code_str(code), success());
    }

    // ---- show ---------------------------------------------------------------------

    #[test]
    fn show_succeeds_for_a_known_pattern() {
        let root = scratch_dir("show-known");
        write_pattern(&root, "summarize", "Summarize.");
        let code = run_with_dir(&root, FabricAction::Show { pattern: "summarize".to_string(), hash: false });
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn show_hash_only_succeeds() {
        let root = scratch_dir("show-hash");
        write_pattern(&root, "summarize", "Summarize.");
        let code = run_with_dir(&root, FabricAction::Show { pattern: "summarize".to_string(), hash: true });
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn show_fails_for_an_unknown_pattern() {
        let root = scratch_dir("show-unknown");
        let code = run_with_dir(&root, FabricAction::Show { pattern: "ghost".to_string(), hash: false });
        assert_eq!(code_str(code), usage_error());
    }

    // ---- run: --dry-run ---------------------------------------------------------

    #[test]
    fn dry_run_succeeds_for_a_pinned_pattern() {
        let root = scratch_dir("dry-run-pinned");
        let body = "Summarize the input.";
        write_pattern(&root, "summarize", body);
        let hash = ll_fabric::content_hash(body.as_bytes());
        write_pins(&root, "summarize", &hash);
        let input = root.join("input.txt");
        fs::write(&input, "raw input").expect("write input");
        let code = run_with_dir(&root, FabricAction::Run { pattern: "summarize".to_string(), input, dry_run: true, receipt: false });
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn dry_run_refuses_an_unpinned_pattern_as_a_scanner_defect() {
        let root = scratch_dir("dry-run-unpinned");
        write_pattern(&root, "summarize", "Summarize the input.");
        let input = root.join("input.txt");
        fs::write(&input, "raw input").expect("write input");
        let code = run_with_dir(&root, FabricAction::Run { pattern: "summarize".to_string(), input, dry_run: true, receipt: false });
        assert_eq!(code_str(code), failure(), "an unpinned pattern in a gate (dry-run) context must be refused, never silently green");
    }

    #[test]
    fn dry_run_refuses_a_drifted_pattern() {
        let root = scratch_dir("dry-run-drifted");
        write_pattern(&root, "summarize", "Summarize the input.");
        write_pins(&root, "summarize", &"f".repeat(64));
        let input = root.join("input.txt");
        fs::write(&input, "raw input").expect("write input");
        let code = run_with_dir(&root, FabricAction::Run { pattern: "summarize".to_string(), input, dry_run: true, receipt: false });
        assert_eq!(code_str(code), failure());
    }

    #[test]
    fn dry_run_fails_for_a_missing_input_file() {
        let root = scratch_dir("dry-run-missing-input");
        write_pattern(&root, "summarize", "Summarize.");
        let code = run_with_dir(
            &root,
            FabricAction::Run { pattern: "summarize".to_string(), input: root.join("does-not-exist.txt"), dry_run: true, receipt: false },
        );
        assert_eq!(code_str(code), usage_error());
    }

    #[test]
    fn dry_run_fails_for_an_unknown_pattern() {
        let root = scratch_dir("dry-run-unknown-pattern");
        let input = root.join("input.txt");
        fs::write(&input, "x").expect("write input");
        let code = run_with_dir(&root, FabricAction::Run { pattern: "ghost".to_string(), input, dry_run: true, receipt: false });
        assert_eq!(code_str(code), failure());
    }

    #[test]
    fn run_rejects_an_input_file_exceeding_the_byte_cap_before_ever_reading_it() {
        // P3-ratified "cap sizes" law: an oversized --input file is refused
        // via `std::fs::metadata` alone, before any read into memory.
        let root = scratch_dir("oversize-input");
        write_pattern(&root, "summarize", "Summarize the input.");
        let input = root.join("huge.txt");
        {
            use std::io::Write as _;
            let mut file = fs::File::create(&input).expect("create oversized input");
            let chunk = vec![b'x'; 1024 * 1024];
            let target = MAX_RUN_INPUT_BYTES + 1;
            let mut written = 0u64;
            while written < target {
                let remaining = usize::try_from(target - written).unwrap_or(usize::MAX);
                let slice = &chunk[..remaining.min(chunk.len())];
                file.write_all(slice).expect("write chunk");
                written += u64::try_from(slice.len()).expect("chunk length fits in u64");
            }
        }
        assert!(fs::metadata(&input).expect("metadata").len() > MAX_RUN_INPUT_BYTES);
        let code = run_with_dir(&root, FabricAction::Run { pattern: "summarize".to_string(), input, dry_run: false, receipt: true });
        assert_eq!(code_str(code), usage_error());
    }

    // ---- run: preview (no --dry-run, no --receipt) -------------------------------

    #[test]
    fn preview_without_receipt_or_dry_run_succeeds_without_running_anything() {
        let root = scratch_dir("preview-only");
        write_pattern(&root, "summarize", "Summarize.");
        let input = root.join("input.txt");
        fs::write(&input, "x").expect("write input");
        let code = run_with_dir(&root, FabricAction::Run { pattern: "summarize".to_string(), input, dry_run: false, receipt: false });
        assert_eq!(code_str(code), success());
    }

    // ---- run: --receipt (live, advisory, EchoModel) ------------------------------

    #[test]
    fn run_with_receipt_succeeds_for_a_pinned_pattern() {
        let root = scratch_dir("run-receipt-pinned");
        let body = "Summarize the input.";
        write_pattern(&root, "summarize", body);
        let hash = ll_fabric::content_hash(body.as_bytes());
        write_pins(&root, "summarize", &hash);
        let input = root.join("input.txt");
        fs::write(&input, "raw input").expect("write input");
        let code = run_with_dir(&root, FabricAction::Run { pattern: "summarize".to_string(), input, dry_run: false, receipt: true });
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn run_with_receipt_succeeds_even_for_an_unpinned_pattern_in_advisory_context() {
        let root = scratch_dir("run-receipt-unpinned-advisory");
        write_pattern(&root, "summarize", "Summarize the input.");
        let input = root.join("input.txt");
        fs::write(&input, "raw input").expect("write input");
        let code = run_with_dir(&root, FabricAction::Run { pattern: "summarize".to_string(), input, dry_run: false, receipt: true });
        assert_eq!(code_str(code), success(), "advisory (non-dry-run, non-gate) context permits an unpinned pattern to run");
    }

    #[test]
    fn run_with_receipt_fails_for_an_unknown_pattern() {
        let root = scratch_dir("run-receipt-unknown");
        let input = root.join("input.txt");
        fs::write(&input, "x").expect("write input");
        let code = run_with_dir(&root, FabricAction::Run { pattern: "ghost".to_string(), input, dry_run: false, receipt: true });
        assert_eq!(code_str(code), failure());
    }

    #[test]
    fn run_with_receipt_fails_for_a_missing_input_file() {
        let root = scratch_dir("run-receipt-missing-input");
        write_pattern(&root, "summarize", "Summarize.");
        let code = run_with_dir(
            &root,
            FabricAction::Run { pattern: "summarize".to_string(), input: root.join("does-not-exist.txt"), dry_run: false, receipt: true },
        );
        assert_eq!(code_str(code), usage_error());
    }

    // ---- pack -----------------------------------------------------------------------

    #[test]
    fn pack_succeeds_over_a_populated_inventory() {
        let root = scratch_dir("pack-ok");
        write_pattern(&root, "summarize", "Summarize.");
        let code = run_with_dir(&root, FabricAction::Pack);
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn pack_succeeds_over_an_empty_inventory() {
        let root = scratch_dir("pack-empty");
        let code = run_with_dir(&root, FabricAction::Pack);
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn pack_never_writes_to_disk() {
        let root = scratch_dir("pack-no-write");
        write_pattern(&root, "summarize", "Summarize.");
        let code = run_with_dir(&root, FabricAction::Pack);
        let patterns_dir = root.join(".lattice").join("fabric").join("patterns");
        let entries_after: Vec<_> = fs::read_dir(&patterns_dir).expect("read dir").collect();
        assert_eq!(entries_after.len(), 1, "pack must never create a new file in the patterns dir");
        assert_eq!(code_str(code), success());
    }

    // ---- audit --------------------------------------------------------------------

    #[test]
    fn audit_without_pinned_flag_always_succeeds() {
        let root = scratch_dir("audit-informational");
        write_pattern(&root, "summarize", "Summarize.");
        let code = run_with_dir(&root, FabricAction::Audit { pinned: false });
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn audit_with_pinned_flag_succeeds_when_every_pattern_is_pinned() {
        let root = scratch_dir("audit-pinned-green");
        let body = "Summarize.";
        write_pattern(&root, "summarize", body);
        let hash = ll_fabric::content_hash(body.as_bytes());
        write_pins(&root, "summarize", &hash);
        let code = run_with_dir(&root, FabricAction::Audit { pinned: true });
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn audit_with_pinned_flag_fails_when_a_pattern_is_unpinned() {
        let root = scratch_dir("audit-pinned-red");
        write_pattern(&root, "summarize", "Summarize.");
        let code = run_with_dir(&root, FabricAction::Audit { pinned: true });
        assert_eq!(code_str(code), failure(), "an unpinned pattern under --pinned audit is a scanner defect, must fail");
    }

    #[test]
    fn audit_with_pinned_flag_over_an_empty_inventory_still_succeeds() {
        let root = scratch_dir("audit-pinned-empty");
        let code = run_with_dir(&root, FabricAction::Audit { pinned: true });
        assert_eq!(code_str(code), success());
    }

    // ---- FabricAction plumbing --------------------------------------------------------

    #[test]
    fn fabric_action_variants_are_equatable() {
        assert_eq!(FabricAction::Status, FabricAction::Status);
        assert_ne!(FabricAction::Status, FabricAction::Patterns);
    }

    #[test]
    fn fabric_action_run_carries_its_fields() {
        let action = FabricAction::Run {
            pattern: "p".to_string(),
            input: PathBuf::from("in.txt"),
            dry_run: true,
            receipt: false,
        };
        let FabricAction::Run { pattern, input, dry_run, receipt } = action else { panic!("expected Run") };
        assert_eq!(pattern, "p");
        assert_eq!(input, PathBuf::from("in.txt"));
        assert!(dry_run);
        assert!(!receipt);
    }
}
