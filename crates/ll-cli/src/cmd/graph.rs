//! `lattice graph <verb>` — P7/T7.1 (`SPEC_p6-p8-completion-and-seal_
//! LL20260707.md` §2 P7-1/P7-6, the NA-1 metabolism gate): `export` writes
//! the capsule vault with bidirectional links; `audit` walks the exported
//! vault against the live capsule store and reddens when a document has
//! drifted stale (`--fail-on-stale`), greening only after `--reconcile`.
//! Composes [`ll_memory::graph`] directly (never over the daemon socket —
//! the same local-file pattern `cmd::just`/`cmd::runbook`/`cmd::fabric`/
//! `cmd::memory` already established).
//!
//! ## Receipts: export/reconcile write them, audit does not
//!
//! `export` and `audit --reconcile` are WRITES (they (re)generate vault
//! notes on disk) and each mints exactly one `cli.graph.{export,reconcile}`
//! receipt through this crate's ONE [`ll_core::ReceiptChain`] writer seam —
//! the identical one-shot, single-chain-per-invocation pattern
//! `cmd::just`/`cmd::runbook`/`cmd::memory` already established. A bare
//! `audit` (without `--reconcile`) is READ-ONLY — it never mutates
//! anything on disk and mints no receipt; its verdict is entirely carried
//! by the process exit code (per this module's own brief: "audit read-only
//! red/green via process exit code").
//!
//! ## `--fail-on-stale` semantics
//!
//! Findings are always PRINTED regardless of `--fail-on-stale` (a plain
//! `audit` is a report, matching `cmd::runbook::index`'s own "report, not a
//! gate" precedent) — only the process EXIT CODE changes: with
//! `--fail-on-stale`, any finding (staleness, or a `--bidi` reciprocity
//! break) fails the process; without it, the same findings are reported but
//! the process still exits `0`.
//!
//! ## `--source` vs a note's own `source` field
//!
//! `--source <path>` overrides which ON-DISK capsule store path this verb
//! audits against (the default is [`DEFAULT_STORE_PATH`]) — a DIFFERENT
//! thing from a note's own frontmatter `source` field (recorded by
//! [`ll_memory::graph::export_vault`], naming the capsule a note derives
//! from). See that module's own docs for the same disambiguation.
//!
//! `bin/lattice.rs`'s clap tree is a different fiber's lease at this build
//! phase (see `cmd::agent`'s own module docs for the identical precedent),
//! so this noun is reachable today only via `cmd::mod`'s own reachability
//! test and this module's own tests, not yet via `lattice graph ...` at the
//! top level.
//!
//! ## T7.4 (LLM-operability pack): `--json` parity + error next-action hints
//!
//! [`run`] now threads a `json` flag (the same convention `cmd::model`/
//! `cmd::memory` already established) to both verbs. `export`'s JSON shape
//! is `{"vault_dir", "count", "notes": [{"id", "index",
//! "source_content_hash", "prev_id", "next_id"}], "receipt_id"}`; `audit`'s
//! is `{"mode", "checked", "clean", "fail_on_stale", "findings": [...],
//! "reconciled"}` — every field drawn from the exact same values the
//! human-first branch already prints, never a reshaped or additional
//! value. Every error path renders through [`crate::cmd::error_with_hint`]
//! so a caller always reads a concrete next step, never a bare failure.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Subcommand;
use ll_core::{CoreError, Evidence, LatticeReceipt, PermissionClass, ReceiptChain, ReceiptId, Verdict};
use ll_memory::graph::{audit_bidi, audit_staleness, export_vault, BidiBreak, ExportedNote, StaleFinding};
use ll_memory::store::{ensure_dir_no_symlink, CapsuleStore};
use serde_json::{json, Value};

use crate::cmd::error_with_hint;
use crate::timeutil::{now_rfc3339, sanitize_id_component};

/// The actor every receipt this noun mints records.
const CLI_ACTOR: &str = "lattice-cli";

/// The [`ReceiptChain`] checkpoint interval this noun's one-shot,
/// single-receipt chains use.
const CHECKPOINT_INTERVAL: usize = 1_000_000;

/// Exit code for a usage/IO error (an unreadable/uncreatable capsule
/// store), matching `bin/lattice.rs`'s established convention.
const USAGE_ERROR_EXIT_CODE: u8 = 2;

/// The default capsule-store path this noun audits/exports against,
/// matching `cmd::memory::DEFAULT_STORE_PATH` (the same store both nouns
/// operate over).
const DEFAULT_STORE_PATH: &str = ".lattice/memory/capsules.json";

/// The default vault export directory, alongside the default store path.
const DEFAULT_VAULT_DIR: &str = ".lattice/memory/vault";

/// Next-action hint for a failure creating the store's parent directory.
const CREATE_DIR_HINT: &str = "ensure the parent directory is writable and that no plain file \
                                already occupies that path";

/// Next-action hint for a failure opening (or first-creating) the capsule
/// store file itself.
const OPEN_STORE_HINT: &str = "if this reports corruption or a chain-tamper, back up then remove \
                                the store file to start a fresh one; a permissions/IO error means \
                                fix the file mode and retry";

/// Next-action hint for an `export_vault`/`audit --reconcile` write failure.
const EXPORT_FAILURE_HINT: &str = "ensure the vault directory is writable; if the store itself \
                                    fails to read, inspect it with `lattice memory recall` first";

/// Next-action hint for an `audit --bidi` reciprocity-check failure.
const BIDI_FAILURE_HINT: &str = "a note under the vault directory may be hand-edited or corrupt — \
                                  re-run with `--reconcile` to regenerate it from the live store";

/// Next-action hint for a bare (non-`--bidi`) staleness-audit failure.
const STALENESS_FAILURE_HINT: &str = "run `lattice graph export` (or `audit --reconcile`) to bring \
                                       the vault back in sync with the live store";

/// Next-action hint for an internal (should-not-happen) failure building or
/// appending this crate's own receipt.
const INTERNAL_RECEIPT_HINT: &str = "this is an internal defect, not a usage error — re-run the \
                                      same command and report it if it recurs";

/// `lattice graph <verb>`.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum GraphAction {
    /// Export the capsule vault with bidirectional links.
    Export,
    /// Audit the exported vault against the live capsule store for drift.
    Audit {
        /// Exit non-zero if any exported document has drifted stale against
        /// the live capsule store (or, with `--bidi`, if any bidirectional
        /// link is not reciprocated). Without this flag, findings are still
        /// printed but the process exits `0` (report-only).
        #[arg(long)]
        fail_on_stale: bool,
        /// Re-derive the exported vault from the live store before
        /// checking (mints a `cli.graph.reconcile` receipt), rather than
        /// only comparing against what is already on disk.
        #[arg(long)]
        reconcile: bool,
        /// Restrict the audit to bidirectional-link consistency only
        /// (disk-local; never consults the live capsule store).
        #[arg(long)]
        bidi: bool,
        /// An explicit capsule-store path to audit against, overriding
        /// [`DEFAULT_STORE_PATH`].
        #[arg(long)]
        source: Option<PathBuf>,
    },
}

/// Runs `lattice graph <verb>` against the default store path and vault
/// directory.
///
/// `json`, when set, emits a machine-readable mirror of the same values the
/// human-first branch prints (see this module's own docs).
#[must_use]
pub fn run(json: bool, action: &GraphAction) -> ExitCode {
    run_with(Path::new(DEFAULT_STORE_PATH), Path::new(DEFAULT_VAULT_DIR), json, action)
}

fn run_with(default_store_path: &Path, vault_dir: &Path, json: bool, action: &GraphAction) -> ExitCode {
    match action {
        GraphAction::Export => run_export(default_store_path, vault_dir, json),
        GraphAction::Audit {
            fail_on_stale,
            reconcile,
            bidi,
            source,
        } => run_audit(default_store_path, vault_dir, json, *fail_on_stale, *reconcile, *bidi, source.as_deref()),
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
                        &format!("lattice graph: failed to create '{}'", parent.display()),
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
                &format!("lattice graph: failed to open capsule store '{}'", store_path.display()),
                err,
                OPEN_STORE_HINT
            )
        );
        ExitCode::from(USAGE_ERROR_EXIT_CODE)
    })
}

fn fresh_receipt_id(verb: &str, ts: &str) -> Result<ReceiptId, CoreError> {
    let compact_ts: String = ts.chars().filter(char::is_ascii_alphanumeric).collect();
    ReceiptId::new(format!("cli-graph-{}-{compact_ts}", sanitize_id_component(verb)))
}

/// Mints exactly one receipt through a fresh, one-shot [`ReceiptChain`] —
/// the identical pattern `cmd::just::run_run`/`cmd::runbook::run_run` use.
///
/// # Errors
///
/// Returns a human-readable message on any failure building the receipt id,
/// the chain, the receipt itself, or appending it.
fn mint_receipt(verb: &str, action: &str, evidence: Vec<Evidence>) -> Result<String, String> {
    let ts = now_rfc3339();
    let id = fresh_receipt_id(verb, &ts).map_err(|err| err.to_string())?;
    let mut chain = ReceiptChain::new(CHECKPOINT_INTERVAL).map_err(|err| err.to_string())?;
    let receipt = LatticeReceipt::new(id, ts, CLI_ACTOR, action, PermissionClass::LocalWrite, Verdict::Pass, evidence)
        .map_err(|err| err.to_string())?;
    let outcome = chain.append(receipt).map_err(|err| err.to_string())?;
    Ok(chain.receipts()[outcome.index].id.as_str().to_string())
}

/// Renders one [`ExportedNote`] as its `--json` value: the exact same
/// fields the human-first `EXPORTED ...` line + note-graph carry.
fn exported_note_json(note: &ExportedNote) -> Value {
    json!({
        "id": note.id,
        "index": note.index,
        "source_content_hash": note.source_content_hash,
        "prev_id": note.prev_id,
        "next_id": note.next_id,
    })
}

/// Renders one [`StaleFinding`] as its `--json` value.
fn stale_finding_json(finding: &StaleFinding) -> Value {
    json!({
        "capsule_index": finding.capsule_index,
        "note_id": finding.note_id,
        "reason": finding.reason,
    })
}

/// Renders one [`BidiBreak`] as its `--json` value.
fn bidi_break_json(brk: &BidiBreak) -> Value {
    json!({"note_id": brk.note_id, "reason": brk.reason})
}

fn run_export(store_path: &Path, vault_dir: &Path, json: bool) -> ExitCode {
    let store = match open_store(store_path) {
        Ok(store) => store,
        Err(code) => return code,
    };
    let exported = match export_vault(&store, vault_dir) {
        Ok(exported) => exported,
        Err(err) => {
            eprintln!("{}", error_with_hint("lattice graph export", err, EXPORT_FAILURE_HINT));
            return ExitCode::FAILURE;
        }
    };

    let evidence = vec![
        Evidence::new("notes_exported", exported.len().to_string()),
        Evidence::new("vault_dir", vault_dir.display().to_string()),
    ];
    let receipt_id = match mint_receipt("export", "cli.graph.export", evidence) {
        Ok(receipt_id) => receipt_id,
        Err(err) => {
            eprintln!(
                "{}",
                error_with_hint("lattice graph export: failed to mint receipt", err, INTERNAL_RECEIPT_HINT)
            );
            return ExitCode::FAILURE;
        }
    };

    if json {
        let notes: Vec<Value> = exported.iter().map(exported_note_json).collect();
        println!(
            "{}",
            json!({
                "vault_dir": vault_dir.display().to_string(),
                "count": exported.len(),
                "notes": notes,
                "receipt_id": receipt_id,
            })
        );
    } else {
        for note in &exported {
            println!("EXPORTED {} (source={})", note.id, note.source_content_hash);
        }
        println!("{} note(s) exported to '{}'", exported.len(), vault_dir.display());
        println!("receipt: {receipt_id}");
    }
    ExitCode::SUCCESS
}

#[allow(clippy::fn_params_excessive_bools)]
/// Runs the `--reconcile` step of `audit`: re-derives the exported vault
/// from `store`, mints its `cli.graph.reconcile` receipt, and (in
/// human-first mode) prints the same `RECONCILED ...`/`receipt: ...` lines
/// `run_audit` always printed before this function existed. Returns the
/// `--json` fragment for this step on success, or the process [`ExitCode`]
/// to return immediately on any failure.
fn run_audit_reconcile(store: &CapsuleStore, vault_dir: &Path, store_path: &Path, json: bool) -> Result<Value, ExitCode> {
    let exported = export_vault(store, vault_dir).map_err(|err| {
        eprintln!(
            "{}",
            error_with_hint("lattice graph audit --reconcile", err, EXPORT_FAILURE_HINT)
        );
        ExitCode::FAILURE
    })?;
    let evidence = vec![
        Evidence::new("notes_reconciled", exported.len().to_string()),
        Evidence::new("vault_dir", vault_dir.display().to_string()),
    ];
    let receipt_id = mint_receipt("reconcile", "cli.graph.reconcile", evidence).map_err(|err| {
        eprintln!(
            "{}",
            error_with_hint("lattice graph audit --reconcile: failed to mint receipt", err, INTERNAL_RECEIPT_HINT)
        );
        ExitCode::FAILURE
    })?;
    if !json {
        println!(
            "RECONCILED {} note(s) in '{}' from store '{}'",
            exported.len(),
            vault_dir.display(),
            store_path.display()
        );
        println!("receipt: {receipt_id}");
    }
    Ok(json!({"count": exported.len(), "receipt_id": receipt_id}))
}

/// One audit branch's outcome: which mode ran, whether it came back clean,
/// its findings rendered as `--json` values, and how many things it
/// checked — the common shape both the `--bidi` and the bare staleness
/// branch of `run_audit` produce.
struct AuditOutcome {
    mode: &'static str,
    clean: bool,
    findings_json: Vec<Value>,
    checked: usize,
}

/// Runs the `--bidi` branch of `audit`: disk-local reciprocity checking,
/// never consulting the live store.
fn run_audit_bidi(vault_dir: &Path, json: bool) -> Result<AuditOutcome, ExitCode> {
    let report = audit_bidi(vault_dir).map_err(|err| {
        eprintln!("{}", error_with_hint("lattice graph audit --bidi", err, BIDI_FAILURE_HINT));
        ExitCode::FAILURE
    })?;
    if !json {
        for brk in &report.breaks {
            println!("BIDI-BREAK {}: {}", brk.note_id, brk.reason);
        }
        println!(
            "{} note(s) checked for bidirectional reciprocity, {} break(s)",
            report.notes_checked,
            report.breaks.len()
        );
    }
    Ok(AuditOutcome {
        mode: "bidi",
        clean: report.is_reciprocal(),
        findings_json: report.breaks.iter().map(bidi_break_json).collect(),
        checked: report.notes_checked,
    })
}

/// Runs the bare (non-`--bidi`) branch of `audit`: compares `store`'s live
/// capsules against the exported vault for drift.
fn run_audit_staleness(store: &CapsuleStore, vault_dir: &Path, json: bool) -> Result<AuditOutcome, ExitCode> {
    let report = audit_staleness(store, vault_dir).map_err(|err| {
        eprintln!("{}", error_with_hint("lattice graph audit", err, STALENESS_FAILURE_HINT));
        ExitCode::FAILURE
    })?;
    if !json {
        for finding in &report.findings {
            println!("STALE {}: {}", finding.note_id, finding.reason);
        }
        println!(
            "{} capsule(s) checked, {} stale finding(s)",
            report.capsules_checked,
            report.findings.len()
        );
    }
    Ok(AuditOutcome {
        mode: "staleness",
        clean: report.is_fresh(),
        findings_json: report.findings.iter().map(stale_finding_json).collect(),
        checked: report.capsules_checked,
    })
}

#[allow(clippy::fn_params_excessive_bools)]
fn run_audit(
    default_store_path: &Path,
    vault_dir: &Path,
    json: bool,
    fail_on_stale: bool,
    reconcile: bool,
    bidi: bool,
    source: Option<&Path>,
) -> ExitCode {
    let store_path = source.unwrap_or(default_store_path);
    let store = match open_store(store_path) {
        Ok(store) => store,
        Err(code) => return code,
    };

    let reconciled_json = if reconcile {
        match run_audit_reconcile(&store, vault_dir, store_path, json) {
            Ok(value) => Some(value),
            Err(code) => return code,
        }
    } else {
        None
    };

    let outcome = if bidi {
        run_audit_bidi(vault_dir, json)
    } else {
        run_audit_staleness(&store, vault_dir, json)
    };
    let outcome = match outcome {
        Ok(outcome) => outcome,
        Err(code) => return code,
    };

    if json {
        println!(
            "{}",
            json!({
                "mode": outcome.mode,
                "checked": outcome.checked,
                "clean": outcome.clean,
                "fail_on_stale": fail_on_stale,
                "findings": outcome.findings_json,
                "reconciled": reconciled_json,
            })
        );
    }

    if outcome.clean || !fail_on_stale {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::process::ExitCode;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{
        bidi_break_json, error_with_hint, exported_note_json, open_store, run_with, stale_finding_json, GraphAction, BIDI_FAILURE_HINT,
        CREATE_DIR_HINT, EXPORT_FAILURE_HINT, INTERNAL_RECEIPT_HINT, OPEN_STORE_HINT, STALENESS_FAILURE_HINT,
    };

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct ScratchPaths {
        store_path: PathBuf,
        vault_dir: PathBuf,
        root: PathBuf,
    }

    fn scratch(label: &str) -> ScratchPaths {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!(
            "ll-cli-cmd-graph-test-{label}-{n}-{}",
            std::process::id()
        ));
        ScratchPaths {
            store_path: root.join("capsules.json"),
            vault_dir: root.join("vault"),
            root,
        }
    }

    fn cleanup(paths: &ScratchPaths) {
        let _ = std::fs::remove_dir_all(&paths.root);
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

    fn default_audit() -> GraphAction {
        GraphAction::Audit {
            fail_on_stale: false,
            reconcile: false,
            bidi: false,
            source: None,
        }
    }

    fn remember(store_path: &std::path::Path, text: &str) {
        let mut store = open_store(store_path).expect("opens");
        ll_memory::recall::remember(&mut store, serde_json::json!(text)).expect("remembers");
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
        let s = scratch("open-store-symlink-ancestor");
        let outside = scratch("open-store-symlink-ancestor-outside");
        std::fs::create_dir_all(&s.root).expect("create root");
        std::fs::create_dir_all(&outside.root).expect("create outside root");
        let linked = s.root.join("linked");
        std::os::unix::fs::symlink(&outside.root, &linked).expect("seed attacker ancestor symlink");
        let store_path = linked.join("nested").join("capsules.json");

        let result = open_store(&store_path);
        assert!(result.is_err(), "must refuse rather than mkdir through the symlinked ancestor");
        assert!(
            !outside.root.join("nested").exists(),
            "must never create a directory through the symlinked ancestor"
        );

        cleanup(&s);
        cleanup(&outside);
    }

    // ---- export ---------------------------------------------------------------

    #[test]
    fn export_over_an_empty_store_succeeds() {
        let s = scratch("export-empty");
        let code = run_with(&s.store_path, &s.vault_dir, false, &GraphAction::Export);
        assert_eq!(code_str(code), success());
        cleanup(&s);
    }

    #[test]
    fn export_writes_notes_for_every_capsule() {
        let s = scratch("export-writes-notes");
        remember(&s.store_path, "a fact");
        remember(&s.store_path, "another fact");
        run_with(&s.store_path, &s.vault_dir, false, &GraphAction::Export);
        assert!(s.vault_dir.join("capsule-000000.md").exists());
        assert!(s.vault_dir.join("capsule-000001.md").exists());
        cleanup(&s);
    }

    #[test]
    fn export_mints_a_receipt() {
        let s = scratch("export-mints-receipt");
        remember(&s.store_path, "a fact");
        let code = run_with(&s.store_path, &s.vault_dir, false, &GraphAction::Export);
        assert_eq!(code_str(code), success());
        cleanup(&s);
    }

    #[test]
    fn export_over_an_unopenable_store_is_a_usage_error() {
        let s = scratch("export-bad-store");
        std::fs::create_dir_all(&s.root).expect("create root");
        let blocker = s.root.join("blocker");
        std::fs::write(&blocker, "not a directory").expect("write blocker");
        let bad_store = blocker.join("capsules.json");
        let code = run_with(&bad_store, &s.vault_dir, false, &GraphAction::Export);
        assert_ne!(code_str(code), success());
        cleanup(&s);
    }

    // ---- audit: clean vault -----------------------------------------------------

    #[test]
    fn audit_immediately_after_export_is_clean() {
        let s = scratch("audit-clean-after-export");
        remember(&s.store_path, "a fact");
        run_with(&s.store_path, &s.vault_dir, false, &GraphAction::Export);
        let code = run_with(&s.store_path, &s.vault_dir, false, &default_audit());
        assert_eq!(code_str(code), success());
        cleanup(&s);
    }

    #[test]
    fn audit_of_an_empty_store_with_no_vault_is_clean() {
        let s = scratch("audit-empty-store");
        let code = run_with(&s.store_path, &s.vault_dir, false, &default_audit());
        assert_eq!(code_str(code), success());
        cleanup(&s);
    }

    // ---- audit: SEEDED STALE reddens with --fail-on-stale -----------------------

    #[test]
    fn audit_fail_on_stale_reddens_when_the_vault_was_never_exported() {
        let s = scratch("audit-reddens-never-exported");
        remember(&s.store_path, "a fact");
        let action = GraphAction::Audit {
            fail_on_stale: true,
            reconcile: false,
            bidi: false,
            source: None,
        };
        let code = run_with(&s.store_path, &s.vault_dir, false, &action);
        assert_eq!(code_str(code), failure(), "an un-exported non-empty store must redden with --fail-on-stale");
        cleanup(&s);
    }

    #[test]
    fn audit_without_fail_on_stale_still_succeeds_even_when_stale() {
        let s = scratch("audit-report-only-without-flag");
        remember(&s.store_path, "a fact");
        let code = run_with(&s.store_path, &s.vault_dir, false, &default_audit());
        assert_eq!(code_str(code), success(), "without --fail-on-stale, staleness is reported, not gated");
        cleanup(&s);
    }

    #[test]
    fn audit_fail_on_stale_reddens_when_a_capsule_was_admitted_after_export() {
        let s = scratch("audit-reddens-post-export-admit");
        remember(&s.store_path, "a fact");
        run_with(&s.store_path, &s.vault_dir, false, &GraphAction::Export);
        remember(&s.store_path, "a second fact");
        let action = GraphAction::Audit {
            fail_on_stale: true,
            reconcile: false,
            bidi: false,
            source: None,
        };
        let code = run_with(&s.store_path, &s.vault_dir, false, &action);
        assert_eq!(code_str(code), failure());
        cleanup(&s);
    }

    // ---- audit: --reconcile GREENS the seeded staleness (BOTH directions) -------

    #[test]
    fn audit_reconcile_greens_a_vault_that_was_never_exported() {
        let s = scratch("reconcile-greens-never-exported");
        remember(&s.store_path, "a fact");

        // RED direction: --fail-on-stale alone reddens.
        let red_action = GraphAction::Audit {
            fail_on_stale: true,
            reconcile: false,
            bidi: false,
            source: None,
        };
        assert_eq!(code_str(run_with(&s.store_path, &s.vault_dir, false, &red_action)), failure());

        // GREEN direction: --reconcile --fail-on-stale together succeed.
        let green_action = GraphAction::Audit {
            fail_on_stale: true,
            reconcile: true,
            bidi: false,
            source: None,
        };
        assert_eq!(code_str(run_with(&s.store_path, &s.vault_dir, false, &green_action)), success());
        cleanup(&s);
    }

    #[test]
    fn audit_reconcile_greens_a_vault_that_missed_new_capsules() {
        let s = scratch("reconcile-greens-missed-capsules");
        remember(&s.store_path, "first");
        run_with(&s.store_path, &s.vault_dir, false, &GraphAction::Export);
        remember(&s.store_path, "second");

        let red_action = GraphAction::Audit {
            fail_on_stale: true,
            reconcile: false,
            bidi: false,
            source: None,
        };
        assert_eq!(code_str(run_with(&s.store_path, &s.vault_dir, false, &red_action)), failure());

        let green_action = GraphAction::Audit {
            fail_on_stale: true,
            reconcile: true,
            bidi: false,
            source: None,
        };
        assert_eq!(code_str(run_with(&s.store_path, &s.vault_dir, false, &green_action)), success());
        cleanup(&s);
    }

    #[test]
    fn audit_reconcile_mints_its_own_receipt() {
        let s = scratch("reconcile-mints-receipt");
        remember(&s.store_path, "a fact");
        let action = GraphAction::Audit {
            fail_on_stale: false,
            reconcile: true,
            bidi: false,
            source: None,
        };
        let code = run_with(&s.store_path, &s.vault_dir, false, &action);
        assert_eq!(code_str(code), success());
        cleanup(&s);
    }

    // ---- audit: --bidi ----------------------------------------------------------

    #[test]
    fn audit_bidi_over_a_fresh_export_is_clean() {
        let s = scratch("bidi-fresh");
        remember(&s.store_path, "a");
        remember(&s.store_path, "b");
        run_with(&s.store_path, &s.vault_dir, false, &GraphAction::Export);
        let action = GraphAction::Audit {
            fail_on_stale: true,
            reconcile: false,
            bidi: true,
            source: None,
        };
        assert_eq!(code_str(run_with(&s.store_path, &s.vault_dir, false, &action)), success());
        cleanup(&s);
    }

    #[test]
    fn audit_bidi_fail_on_stale_reddens_a_hand_broken_link() {
        let s = scratch("bidi-reddens-broken-link");
        remember(&s.store_path, "a");
        remember(&s.store_path, "b");
        run_with(&s.store_path, &s.vault_dir, false, &GraphAction::Export);
        let note1 = s.vault_dir.join("capsule-000001.md");
        let raw = std::fs::read_to_string(&note1).expect("reads back");
        let broken = raw.replace("prev: capsule-000000\n", "");
        std::fs::write(&note1, broken).expect("writes broken note");

        let action = GraphAction::Audit {
            fail_on_stale: true,
            reconcile: false,
            bidi: true,
            source: None,
        };
        assert_eq!(code_str(run_with(&s.store_path, &s.vault_dir, false, &action)), failure());
        cleanup(&s);
    }

    #[test]
    fn audit_bidi_reconcile_greens_a_hand_broken_link() {
        let s = scratch("bidi-reconcile-greens");
        remember(&s.store_path, "a");
        remember(&s.store_path, "b");
        run_with(&s.store_path, &s.vault_dir, false, &GraphAction::Export);
        let note1 = s.vault_dir.join("capsule-000001.md");
        let raw = std::fs::read_to_string(&note1).expect("reads back");
        let broken = raw.replace("prev: capsule-000000\n", "");
        std::fs::write(&note1, broken).expect("writes broken note");

        let reconcile_bidi = GraphAction::Audit {
            fail_on_stale: true,
            reconcile: true,
            bidi: true,
            source: None,
        };
        assert_eq!(code_str(run_with(&s.store_path, &s.vault_dir, false, &reconcile_bidi)), success());
        cleanup(&s);
    }

    // ---- audit: P7 SHO r3 -- an existing-but-unreadable vault must NEVER exit ----
    // green (the false-green in the NA-1 metabolism gate this campaign closes:
    // `graph audit`/`graph audit --bidi` previously reported a clean, empty
    // audit for a vault it could not actually read).

    #[test]
    fn audit_bidi_over_an_existing_but_unreadable_vault_never_exits_green() {
        let s = scratch("bidi-unreadable-vault-never-green");
        remember(&s.store_path, "a");
        run_with(&s.store_path, &s.vault_dir, false, &GraphAction::Export);
        std::fs::set_permissions(&s.vault_dir, std::fs::Permissions::from_mode(0o000)).expect("lock down vault dir");

        // Even WITHOUT --fail-on-stale: a real read failure must fail the
        // command outright, never silently report success.
        let action = GraphAction::Audit {
            fail_on_stale: false,
            reconcile: false,
            bidi: true,
            source: None,
        };
        let code = run_with(&s.store_path, &s.vault_dir, false, &action);

        // Restore perms before cleanup, or `remove_dir_all` cannot even
        // list the vault to remove it.
        std::fs::set_permissions(&s.vault_dir, std::fs::Permissions::from_mode(0o700)).expect("restore perms for cleanup");

        assert_eq!(
            code_str(code),
            failure(),
            "an existing-but-unreadable vault must never exit green, even without --fail-on-stale"
        );
        cleanup(&s);
    }

    #[test]
    fn audit_staleness_over_an_existing_but_unreadable_vault_never_exits_green() {
        let s = scratch("staleness-unreadable-vault-never-green");
        remember(&s.store_path, "a");
        run_with(&s.store_path, &s.vault_dir, false, &GraphAction::Export);
        std::fs::set_permissions(&s.vault_dir, std::fs::Permissions::from_mode(0o000)).expect("lock down vault dir");

        let code = run_with(&s.store_path, &s.vault_dir, false, &default_audit());

        std::fs::set_permissions(&s.vault_dir, std::fs::Permissions::from_mode(0o700)).expect("restore perms for cleanup");

        assert_eq!(
            code_str(code),
            failure(),
            "an existing-but-unreadable vault must never exit green, even without --fail-on-stale"
        );
        cleanup(&s);
    }

    // ---- audit: --source overrides the store path -------------------------------

    #[test]
    fn audit_source_flag_overrides_the_default_store_path() {
        let s = scratch("source-overrides-store");
        let alt = scratch("source-alt-store");
        remember(&alt.store_path, "in the alternate store");
        run_with(&alt.store_path, &s.vault_dir, false, &GraphAction::Export);
        let action = GraphAction::Audit {
            fail_on_stale: true,
            reconcile: false,
            bidi: false,
            source: Some(alt.store_path.clone()),
        };
        // Auditing the DEFAULT (empty, never-remembered) store_path but with
        // --source pointed at the alternate store that WAS exported: clean.
        let code = run_with(&s.store_path, &s.vault_dir, false, &action);
        assert_eq!(code_str(code), success());
        cleanup(&s);
        cleanup(&alt);
    }

    // ---- GraphAction plumbing ----------------------------------------------------

    #[test]
    fn graph_action_export_and_audit_are_distinct() {
        assert_ne!(GraphAction::Export, default_audit());
    }

    #[test]
    fn graph_action_audit_carries_its_flags() {
        let action = GraphAction::Audit {
            fail_on_stale: true,
            reconcile: false,
            bidi: true,
            source: None,
        };
        let GraphAction::Audit { fail_on_stale, bidi, .. } = action else { panic!("expected Audit") };
        assert!(fail_on_stale);
        assert!(bidi);
    }

    #[test]
    fn graph_action_clones_equal_to_itself() {
        for action in [GraphAction::Export, default_audit()] {
            assert_eq!(action.clone(), action);
        }
    }

    #[test]
    fn graph_action_is_debug_formattable() {
        assert!(format!("{:?}", GraphAction::Export).contains("Export"));
        assert!(format!("{:?}", default_audit()).contains("Audit"));
    }

    // ---- --json parity (T7.4) --------------------------------------------------

    #[test]
    fn export_json_mode_succeeds_over_an_empty_store() {
        let s = scratch("json-export-empty");
        let code = run_with(&s.store_path, &s.vault_dir, true, &GraphAction::Export);
        assert_eq!(code_str(code), success());
        cleanup(&s);
    }

    #[test]
    fn export_json_mode_still_writes_the_same_notes_to_disk() {
        let s = scratch("json-export-writes");
        remember(&s.store_path, "a fact");
        let code = run_with(&s.store_path, &s.vault_dir, true, &GraphAction::Export);
        assert_eq!(code_str(code), success());
        assert!(s.vault_dir.join("capsule-000000.md").exists());
        cleanup(&s);
    }

    #[test]
    fn exported_note_json_mirrors_every_field_the_human_line_prints() {
        let s = scratch("json-parity-export-fields");
        remember(&s.store_path, "parity fixture fact");
        let store = open_store(&s.store_path).expect("opens");
        let exported = ll_memory::graph::export_vault(&store, &s.vault_dir).expect("exports");
        assert_eq!(exported.len(), 1);
        let note = &exported[0];
        let human_line = format!("EXPORTED {} (source={})", note.id, note.source_content_hash);
        assert!(human_line.contains(&note.id));
        let value = exported_note_json(note);
        assert_eq!(value["id"], note.id);
        assert_eq!(value["index"], note.index);
        assert_eq!(value["source_content_hash"], note.source_content_hash);
        assert_eq!(value["prev_id"], serde_json::json!(note.prev_id));
        assert_eq!(value["next_id"], serde_json::json!(note.next_id));
        cleanup(&s);
    }

    #[test]
    fn audit_json_mode_succeeds_over_a_fresh_export() {
        let s = scratch("json-audit-fresh");
        remember(&s.store_path, "fresh fact");
        run_with(&s.store_path, &s.vault_dir, false, &GraphAction::Export);
        let code = run_with(&s.store_path, &s.vault_dir, true, &default_audit());
        assert_eq!(code_str(code), success());
        cleanup(&s);
    }

    #[test]
    fn audit_json_mode_still_reports_failure_for_a_stale_vault_with_fail_on_stale() {
        let s = scratch("json-audit-stale");
        remember(&s.store_path, "never exported");
        let action = GraphAction::Audit {
            fail_on_stale: true,
            reconcile: false,
            bidi: false,
            source: None,
        };
        let code = run_with(&s.store_path, &s.vault_dir, true, &action);
        assert_eq!(code_str(code), failure());
        cleanup(&s);
    }

    #[test]
    fn audit_json_mode_and_human_mode_agree_on_the_exit_code() {
        let s_json = scratch("json-vs-human-audit-a");
        let s_human = scratch("json-vs-human-audit-b");
        remember(&s_json.store_path, "never exported");
        remember(&s_human.store_path, "never exported");
        let action = GraphAction::Audit {
            fail_on_stale: true,
            reconcile: false,
            bidi: false,
            source: None,
        };
        let json_code = run_with(&s_json.store_path, &s_json.vault_dir, true, &action);
        let human_code = run_with(&s_human.store_path, &s_human.vault_dir, false, &action);
        assert_eq!(code_str(json_code), code_str(human_code));
        cleanup(&s_json);
        cleanup(&s_human);
    }

    #[test]
    fn stale_finding_json_mirrors_the_human_line_fields() {
        let s = scratch("json-parity-stale-fields");
        remember(&s.store_path, "never exported at all");
        let store = open_store(&s.store_path).expect("opens");
        let report = ll_memory::graph::audit_staleness(&store, &s.vault_dir).expect("audits");
        assert_eq!(report.findings.len(), 1);
        let finding = &report.findings[0];
        let human_line = format!("STALE {}: {}", finding.note_id, finding.reason);
        assert!(human_line.contains(&finding.note_id));
        let value = stale_finding_json(finding);
        assert_eq!(value["note_id"], finding.note_id);
        assert_eq!(value["reason"], finding.reason);
        assert_eq!(value["capsule_index"], finding.capsule_index);
        cleanup(&s);
    }

    #[test]
    fn bidi_break_json_mirrors_the_human_line_fields() {
        let s = scratch("json-parity-bidi-fields");
        remember(&s.store_path, "a fact");
        run_with(&s.store_path, &s.vault_dir, false, &GraphAction::Export);
        // Hand-corrupt the exported note's FRONTMATTER (inside the
        // '---'-delimited block, not just appended text) with a `next` link
        // pointed at a note id that will never exist, so the break below is
        // real, not fabricated.
        let note_path = s.vault_dir.join("capsule-000000.md");
        let original = std::fs::read_to_string(&note_path).expect("read note");
        let corrupted = original.replacen("authority:", "next: capsule-999999\nauthority:", 1);
        assert_ne!(corrupted, original, "the frontmatter marker must actually be present to corrupt");
        std::fs::write(&note_path, corrupted).expect("write corrupted note");
        let report = ll_memory::graph::audit_bidi(&s.vault_dir).expect("audits");
        assert_eq!(report.breaks.len(), 1, "the hand-corrupted dangling `next` link must be caught");
        let brk = &report.breaks[0];
        let human_line = format!("BIDI-BREAK {}: {}", brk.note_id, brk.reason);
        assert!(human_line.contains(&brk.note_id));
        let value = bidi_break_json(brk);
        assert_eq!(value["note_id"], brk.note_id);
        assert_eq!(value["reason"], brk.reason);
        cleanup(&s);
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
    fn export_failure_hint_is_non_empty_and_actionable() {
        assert!(!EXPORT_FAILURE_HINT.is_empty());
        assert!(EXPORT_FAILURE_HINT.contains("writable"));
    }

    #[test]
    fn bidi_failure_hint_names_reconcile_as_the_next_step() {
        assert!(!BIDI_FAILURE_HINT.is_empty());
        assert!(BIDI_FAILURE_HINT.contains("--reconcile"));
    }

    #[test]
    fn staleness_failure_hint_names_export_as_the_next_step() {
        assert!(!STALENESS_FAILURE_HINT.is_empty());
        assert!(STALENESS_FAILURE_HINT.contains("lattice graph export"));
    }

    #[test]
    fn internal_receipt_hint_asks_for_a_bug_report_on_recurrence() {
        assert!(!INTERNAL_RECEIPT_HINT.is_empty());
        assert!(INTERNAL_RECEIPT_HINT.contains("report it"));
    }

    #[test]
    fn export_failure_message_would_carry_its_hint() {
        let rendered = error_with_hint("lattice graph export", "boom", EXPORT_FAILURE_HINT);
        assert!(rendered.contains(EXPORT_FAILURE_HINT));
        assert!(rendered.contains("(hint:"));
    }

    #[test]
    fn every_graph_hint_constant_is_distinct() {
        let hints = [
            CREATE_DIR_HINT,
            OPEN_STORE_HINT,
            EXPORT_FAILURE_HINT,
            BIDI_FAILURE_HINT,
            STALENESS_FAILURE_HINT,
            INTERNAL_RECEIPT_HINT,
        ];
        for (i, a) in hints.iter().enumerate() {
            for (j, b) in hints.iter().enumerate() {
                if i != j {
                    assert_ne!(a, b, "hint {i} and {j} must not be identical");
                }
            }
        }
    }
}
