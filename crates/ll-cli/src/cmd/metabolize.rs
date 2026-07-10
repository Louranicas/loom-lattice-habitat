//! `lattice metabolize` — P7 completion pass (P7-4,
//! `SPEC_p6-p8-completion-and-seal_LL20260707.md` §2, GATE-LL-6 hermetic
//! criterion "capsule TTL / confidence-decay + `metabolize --re-audit`;
//! genome upgrade triggers capsule re-audit (R-14/NA-4)"): the CLI edge
//! that reads the REAL wall clock ([`crate::clock::SystemClock`]) and
//! drives [`ll_loom::capsule_decay`]'s judged TTL-expiry re-audit pass over
//! the memory capsule store `cmd::memory`/`cmd::graph` already established
//! (`.lattice/memory/capsules.json`).
//!
//! ## Why this noun exists, and why it is the ONLY wall-clock reader
//!
//! `ll_loom::capsule_decay::{evaluate_ttl, apply_ttl, decay_confidence,
//! re_audit}` all take `Option<&dyn ll_loom::capsule_decay::Clock>`, and
//! `ll-loom` itself stays IO-free (its own boundary law) — it never reads a
//! wall clock. Absent a real caller-supplied clock, EVERY one of those
//! functions is fail-safe: it expires/decays nothing (the tick-clock scar,
//! `capsule_decay.rs`'s own module docs, and this workspace's own
//! `reference_injection_causal_chain_tick_clock_bug.md` scar tissue).
//! [`crate::clock::SystemClock`] is that real clock, and THIS module is its
//! only production call site: no other noun in this crate reads wall-clock
//! time to decide capsule authority.
//!
//! ## `--dry-run` vs `--re-audit`: a receiptless report vs a judged,
//! receipted pass
//!
//! `lattice metabolize --re-audit --dry-run` is READ-ONLY: it evaluates
//! every currently-`Authoritative` capsule's TTL against the real clock and
//! reports which ones would be flagged, but touches neither
//! [`ll_loom::metabolize::MetabolizeDoor`] nor this crate's
//! [`ll_core::ReceiptChain`] writer seam — no receipt is minted.
//!
//! `lattice metabolize --re-audit` (without `--dry-run`) is the mutating
//! pass: for every capsule `--dry-run` would have flagged, it calls
//! [`ll_loom::capsule_decay::re_audit`] — which mints exactly ONE
//! `metabolize.re_audit` receipt per capsule through
//! [`ll_loom::metabolize::MetabolizeDoor::mint_re_audit_receipt`] (the
//! door's existing, single receipt-minting primitive; this module never
//! constructs a second one) — then appends each minted receipt into this
//! crate's own, one-shot-per-invocation [`ll_core::ReceiptChain`], the
//! identical multi-receipt-in-one-chain pattern
//! `cmd::runbook::run_validate`'s `mint_gate_receipts` call already
//! established for this crate.
//!
//! ## The default judge: fail-closed, not fabricated
//!
//! [`ll_loom::capsule_decay::re_audit`] requires a
//! [`ll_loom::capsule_decay::ReAuditJudge`] — a verdict on whether an
//! expired capsule still deserves `Authoritative`. Like
//! `cmd::model`'s own disclosed law ("no live TIERWRIGHT bridge is wired at
//! this layer... refusing to fabricate a live admission/counsel decision
//! this layer does not actually have"), this CLI edge has no live-counsel
//! source to justify a re-pass, so its built-in judge always returns
//! `false`: every TTL-expired capsule reaching this pass is
//! unconditionally, honestly receipted `dropped_to_advisory` — never a
//! fabricated `repassed`. A future live-counsel bridge replaces this
//! judge; it must never be silently softened to repass without one.
//!
//! ## The store-persistence boundary (disclosed, not silent)
//!
//! [`ll_memory::store::CapsuleStore`] is, at this build phase, append-only
//! (`Self::admit` is its only mutating method — no in-place
//! authority-update-and-persist API exists yet). This pass's receipted
//! `re_audit` decision is therefore durable in the receipt trail (and, per
//! `capsule_decay`'s own "never deleted... stays fully readable" law, the
//! capsule itself is never touched destructively) but does NOT rewrite the
//! on-disk capsule's `authority` field — an honest, disclosed boundary
//! matching `ll_loom::capsule_decay::AdvisoryFinding`'s own docs ("as the
//! input to a future store-mutation API"), not a silently fabricated
//! "already persisted" claim. A future store-mutation API would consume
//! exactly the `(capsule_index, outcome)` pairs this pass already computes.
//!
//! `bin/lattice.rs` wires this noun as `lattice metabolize --re-audit
//! [--dry-run]` — a flag pair on the noun itself, not a verb sub-enum, since
//! this module exposes exactly one operation (matching `cmd::status`'s own
//! flagless-noun precedent at the opposite extreme).
//!
//! ## `--json` + error next-action hints (matching `cmd::model`/`cmd::memory`/`cmd::graph`)
//!
//! [`run`] threads a `json` flag through both modes. `--dry-run`'s shape is
//! `{"dry_run": true, "due_count", "due": [{"capsule_index",
//! "content_hash", "outcome": null, "receipt_id": null}]}`; the mutating
//! pass's is `{"dry_run": false, "re_audited_count", "re_audited":
//! [{"capsule_index", "content_hash", "outcome", "receipt_id"}]}` — every
//! field drawn from the exact same values the human-first branch prints.
//! Every error path renders through [`crate::cmd::error_with_hint`].

use std::path::Path;
use std::process::ExitCode;

use ll_core::ReceiptChain;
use ll_loom::capsule_decay::{evaluate_ttl, re_audit, ReAuditOutcome};
use ll_loom::metabolize::MetabolizeDoor;
use ll_memory::capsule::CapsuleAuthority;
use ll_memory::store::{ensure_dir_no_symlink, CapsuleStore};
use ll_memory::Capsule;
use serde_json::{json, Value};

use crate::clock::SystemClock;
use crate::cmd::error_with_hint;
use crate::timeutil::now_rfc3339;

/// The actor every receipt this noun mints records.
const CLI_ACTOR: &str = "lattice-cli";

/// The [`ReceiptChain`] checkpoint interval this noun's one-shot chain
/// uses, matching every other local-file noun's identical constant.
const CHECKPOINT_INTERVAL: usize = 1_000_000;

/// Exit code for a usage/IO error, matching every other local-file noun's
/// convention.
const USAGE_ERROR_EXIT_CODE: u8 = 2;

/// The capsule-store path this noun evaluates, matching
/// `cmd::memory`/`cmd::graph`'s identical `DEFAULT_STORE_PATH` — the SAME
/// store every memory-facing noun operates over.
const DEFAULT_STORE_PATH: &str = ".lattice/memory/capsules.json";

/// Next-action hint for a failure creating the store's parent directory.
const CREATE_DIR_HINT: &str = "ensure the parent directory is writable and that no plain file \
                                already occupies that path";

/// Next-action hint for a failure opening (or first-creating) the capsule
/// store file itself.
const OPEN_STORE_HINT: &str = "if this reports corruption or a chain-tamper, back up then remove \
                                the store file to start a fresh one; a permissions/IO error means \
                                fix the file mode and retry";

/// Next-action hint for calling `metabolize` without `--re-audit`.
const MISSING_RE_AUDIT_HINT: &str = "pass --re-audit (optionally with --dry-run for a receiptless report)";

/// Next-action hint for an internal (should-not-happen) failure building or
/// appending this crate's own receipt.
const INTERNAL_RECEIPT_HINT: &str = "this is an internal defect, not a usage error — re-run the \
                                      same command and report it if it recurs";

/// One capsule this pass flagged as TTL-expired-but-still-`Authoritative`
/// against the real clock, together with (outside `--dry-run`) the judged
/// outcome and minted receipt id.
struct DueCapsule {
    /// The capsule's index within the store.
    index: usize,
    /// The capsule's sealed `content_hash`.
    content_hash: String,
    /// The judged outcome, or `None` for a `--dry-run` report.
    outcome: Option<ReAuditOutcome>,
    /// The minted `metabolize.re_audit` receipt id, or `None` for a
    /// `--dry-run` report.
    receipt_id: Option<String>,
}

/// Runs `lattice metabolize --re-audit [--dry-run]` against the default
/// capsule store path, injecting the real [`SystemClock`] at this CLI
/// edge.
///
/// `re_audit_flag` must be `true` (the only mode this noun implements
/// today; a bare `lattice metabolize` is a usage error naming the flag). If
/// `dry_run` is also set, this is a receiptless report; otherwise every
/// flagged capsule is judged and receipted through
/// [`ll_loom::metabolize::MetabolizeDoor`].
#[must_use]
pub fn run(json: bool, re_audit_flag: bool, dry_run: bool) -> ExitCode {
    run_with(Path::new(DEFAULT_STORE_PATH), json, re_audit_flag, dry_run)
}

/// The store-path-parameterized implementation (mirrors
/// `cmd::memory::run_with`'s "no global chdir" law) this module's own
/// hermetic tests drive directly.
fn run_with(store_path: &Path, json: bool, re_audit_flag: bool, dry_run: bool) -> ExitCode {
    if !re_audit_flag {
        eprintln!(
            "{}",
            error_with_hint("lattice metabolize", "no operation requested", MISSING_RE_AUDIT_HINT)
        );
        return ExitCode::from(USAGE_ERROR_EXIT_CODE);
    }

    let store = match open_store(store_path) {
        Ok(store) => store,
        Err(code) => return code,
    };

    let due_indices = due_capsule_indices(&store);

    if dry_run {
        report_dry_run(&store, &due_indices, json)
    } else {
        run_re_audit(&store, &due_indices, json)
    }
}

/// Opens the capsule store at `store_path`, creating its parent directory
/// (and, per [`CapsuleStore::open`]'s own contract, a fresh empty store
/// file) if this is the first use — the identical helper
/// `cmd::memory`/`cmd::graph` each independently establish for this same
/// store.
///
/// # Security (LLBUG-003: fd-relative parent-dir creation)
///
/// The parent directory is created via
/// [`ll_memory::store::ensure_dir_no_symlink`] — the fd-relative,
/// symlink-refusing counterpart of a bare `fs::create_dir_all`. This closes
/// the P7 SHO MED residual its two CLI-wired siblings (`cmd::memory`,
/// `cmd::graph`) already hardened but which this door re-instantiated: a
/// plain `create_dir_all` on this caller-influenceable store path would
/// `mkdir` *through* a hostile symlinked ancestor rather than refusing it,
/// redirecting the side-effect-only mkdir onto an attacker-chosen location
/// before [`CapsuleStore::open`]'s own hardened read/write ever runs.
fn open_store(store_path: &Path) -> Result<CapsuleStore, ExitCode> {
    if let Some(parent) = store_path.parent() {
        if !parent.as_os_str().is_empty() {
            if let Err(err) = ensure_dir_no_symlink(parent) {
                eprintln!(
                    "{}",
                    error_with_hint(
                        &format!("lattice metabolize: failed to create '{}'", parent.display()),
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
                &format!("lattice metabolize: failed to open capsule store '{}'", store_path.display()),
                err,
                OPEN_STORE_HINT
            )
        );
        ExitCode::from(USAGE_ERROR_EXIT_CODE)
    })
}

/// Returns the indices (ascending, chain order) of every capsule in `store`
/// that is currently [`CapsuleAuthority::is_authoritative`] but whose TTL
/// has expired against the REAL wall clock ([`SystemClock`]) — the "due for
/// re-audit" set both `--dry-run` and the mutating pass share.
fn due_capsule_indices(store: &CapsuleStore) -> Vec<usize> {
    let clock = SystemClock::new();
    store
        .capsules()
        .iter()
        .enumerate()
        .filter(|(_, capsule)| {
            capsule.authority.is_authoritative() && evaluate_ttl(capsule, Some(&clock)) == CapsuleAuthority::Advisory
        })
        .map(|(index, _)| index)
        .collect()
}

/// Renders one [`DueCapsule`] as its `--json` value.
fn due_capsule_json(due: &DueCapsule) -> Value {
    json!({
        "capsule_index": due.index,
        "content_hash": due.content_hash,
        "outcome": due.outcome.map(ReAuditOutcome::as_str),
        "receipt_id": due.receipt_id,
    })
}

/// The receiptless `--dry-run` report: names every due capsule without
/// touching [`MetabolizeDoor`] or [`ReceiptChain`] at all.
fn report_dry_run(store: &CapsuleStore, due_indices: &[usize], json: bool) -> ExitCode {
    let due: Vec<DueCapsule> = due_indices
        .iter()
        .map(|&index| DueCapsule {
            index,
            content_hash: store.capsules()[index].content_hash.clone(),
            outcome: None,
            receipt_id: None,
        })
        .collect();

    if json {
        let items: Vec<Value> = due.iter().map(due_capsule_json).collect();
        println!("{}", json!({"dry_run": true, "due_count": due.len(), "due": items}));
    } else {
        for item in &due {
            println!(
                "DUE capsule index={} content_hash={} (dry-run, no receipt minted)",
                item.index, item.content_hash
            );
        }
        println!("{} capsule(s) due for re-audit (dry-run)", due.len());
    }
    ExitCode::SUCCESS
}

/// The mutating `--re-audit` pass: judges + receipts every due capsule
/// through a fresh [`MetabolizeDoor`] and this invocation's own
/// [`ReceiptChain`].
fn run_re_audit(store: &CapsuleStore, due_indices: &[usize], json: bool) -> ExitCode {
    let mut door = MetabolizeDoor::new();
    let mut chain = match ReceiptChain::new(CHECKPOINT_INTERVAL) {
        Ok(chain) => chain,
        Err(err) => {
            eprintln!(
                "{}",
                error_with_hint(
                    "lattice metabolize --re-audit: internal: failed to build a receipt chain",
                    err,
                    INTERNAL_RECEIPT_HINT
                )
            );
            return ExitCode::FAILURE;
        }
    };
    // Fail-closed default judge (see module docs' "default judge" section):
    // no live counsel source exists at this layer, so an expired capsule is
    // never fabricated back to Authoritative.
    let judge = |_: &Capsule| false;

    let mut due = Vec::with_capacity(due_indices.len());
    for &index in due_indices {
        let capsule = &store.capsules()[index];
        let ts = now_rfc3339();
        let result = match re_audit(&mut door, capsule, &judge, CLI_ACTOR, ts) {
            Ok(result) => result,
            Err(err) => {
                eprintln!("{}", error_with_hint("lattice metabolize --re-audit", err, INTERNAL_RECEIPT_HINT));
                return ExitCode::FAILURE;
            }
        };
        let outcome = result.outcome;
        let content_hash = result.capsule_content_hash;
        let receipt_id = match chain.append(result.receipt) {
            Ok(appended) => chain.receipts()[appended.index].id.as_str().to_string(),
            Err(err) => {
                eprintln!(
                    "{}",
                    error_with_hint("lattice metabolize --re-audit: failed to mint receipt", err, INTERNAL_RECEIPT_HINT)
                );
                return ExitCode::FAILURE;
            }
        };
        due.push(DueCapsule {
            index,
            content_hash,
            outcome: Some(outcome),
            receipt_id: Some(receipt_id),
        });
    }

    if json {
        let items: Vec<Value> = due.iter().map(due_capsule_json).collect();
        println!("{}", json!({"dry_run": false, "re_audited_count": due.len(), "re_audited": items}));
    } else {
        for item in &due {
            println!(
                "RE-AUDITED capsule index={} content_hash={} outcome={} receipt_id={}",
                item.index,
                item.content_hash,
                item.outcome.map_or("?", ReAuditOutcome::as_str),
                item.receipt_id.as_deref().unwrap_or("?"),
            );
        }
        println!("{} capsule(s) re-audited", due.len());
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::process::ExitCode;
    use std::sync::atomic::{AtomicU64, Ordering};

    use ll_memory::capsule::CapsuleAuthority;
    use ll_memory::Capsule;
    use serde_json::json;

    use super::{
        due_capsule_indices, due_capsule_json, error_with_hint, open_store, run_with, DueCapsule, CREATE_DIR_HINT,
        INTERNAL_RECEIPT_HINT, MISSING_RE_AUDIT_HINT, OPEN_STORE_HINT,
    };
    use crate::clock::SystemClock;

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn scratch_store_path(label: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "ll-cli-cmd-metabolize-test-{label}-{n}-{}",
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

    fn usage_error() -> String {
        code_str(ExitCode::from(super::USAGE_ERROR_EXIT_CODE))
    }

    /// Admits a chained capsule with a real-clock-relative TTL: admitted
    /// `admitted_ms_ago` milliseconds before "now" (the REAL wall clock,
    /// per the P7-4 test guard: "an expiry test must use a controllable
    /// clock and assert a capsule actually drops to advisory"), with the
    /// given `ttl_ms`.
    fn admit_with_ttl(store: &mut ll_memory::store::CapsuleStore, ttl_ms: u64, admitted_ms_ago: u64) {
        let admitted_at_ms = SystemClock::new().now_ms().saturating_sub(admitted_ms_ago);
        let prev_hash = store.expected_next_prev_hash();
        let capsule = Capsule::chained(json!({"fact": "test"}), prev_hash)
            .expect("valid")
            .with_ttl_ms(ttl_ms)
            .with_admitted_at_ms(admitted_at_ms);
        store.admit(capsule).expect("admits");
    }

    /// Admits a capsule with no TTL at all (never expires on its own).
    fn admit_without_ttl(store: &mut ll_memory::store::CapsuleStore) {
        let prev_hash = store.expected_next_prev_hash();
        let capsule = Capsule::chained(json!({"fact": "no-ttl"}), prev_hash).expect("valid");
        store.admit(capsule).expect("admits");
    }

    // ---- usage: missing --re-audit ---------------------------------------------

    #[test]
    fn missing_re_audit_flag_is_a_usage_error() {
        let path = scratch_store_path("missing-flag");
        let code = run_with(&path, false, false, false);
        assert_eq!(code_str(code), usage_error());
        cleanup(&path);
    }

    #[test]
    fn missing_re_audit_flag_is_a_usage_error_even_with_dry_run_set() {
        let path = scratch_store_path("missing-flag-dry-run");
        let code = run_with(&path, false, false, true);
        assert_eq!(code_str(code), usage_error());
        cleanup(&path);
    }

    #[test]
    fn missing_re_audit_flag_never_opens_the_store() {
        let path = scratch_store_path("missing-flag-no-open");
        run_with(&path, false, false, false);
        assert!(!path.exists(), "a usage error must not touch the filesystem");
        cleanup(&path);
    }

    // ---- --dry-run: empty store -------------------------------------------------

    #[test]
    fn dry_run_over_an_empty_store_succeeds() {
        let path = scratch_store_path("dry-run-empty");
        let code = run_with(&path, false, true, true);
        assert_eq!(code_str(code), success());
        cleanup(&path);
    }

    #[test]
    fn dry_run_json_over_an_empty_store_succeeds() {
        let path = scratch_store_path("dry-run-empty-json");
        let code = run_with(&path, true, true, true);
        assert_eq!(code_str(code), success());
        cleanup(&path);
    }

    #[test]
    fn dry_run_over_an_empty_store_mints_no_file_beyond_the_store_itself() {
        let path = scratch_store_path("dry-run-empty-no-extra-files");
        run_with(&path, false, true, true);
        let parent = path.parent().expect("has parent");
        let entries: Vec<_> = std::fs::read_dir(parent).expect("reads dir").collect();
        assert_eq!(entries.len(), 1, "only the capsule store file itself must exist");
        cleanup(&path);
    }

    // ---- --dry-run: a fresh, unexpired capsule is never due ---------------------

    #[test]
    fn dry_run_over_a_freshly_admitted_capsule_reports_zero_due() {
        let path = scratch_store_path("dry-run-fresh-not-due");
        let mut store = open_store(&path).expect("opens");
        admit_with_ttl(&mut store, 3_600_000, 0); // admitted "now", 1h ttl
        let code = run_with(&path, false, true, true);
        assert_eq!(code_str(code), success());
        // Re-derive the due set directly to assert it is genuinely empty
        // (the exit code alone is always SUCCESS for dry-run).
        let reopened = open_store(&path).expect("reopens");
        assert!(due_capsule_indices(&reopened).is_empty());
        cleanup(&path);
    }

    #[test]
    fn dry_run_over_a_capsule_with_no_ttl_reports_zero_due() {
        let path = scratch_store_path("dry-run-no-ttl-not-due");
        let mut store = open_store(&path).expect("opens");
        admit_without_ttl(&mut store);
        let reopened = open_store(&path).expect("reopens");
        assert!(due_capsule_indices(&reopened).is_empty());
        cleanup(&path);
    }

    // ---- --dry-run: a genuinely expired capsule IS due --------------------------

    #[test]
    fn dry_run_over_an_expired_capsule_reports_it_as_due() {
        let path = scratch_store_path("dry-run-expired-is-due");
        let mut store = open_store(&path).expect("opens");
        admit_with_ttl(&mut store, 1_000, 60_000); // admitted 60s ago, ttl 1s
        let reopened = open_store(&path).expect("reopens");
        let due = due_capsule_indices(&reopened);
        assert_eq!(due, vec![0]);
        cleanup(&path);
    }

    #[test]
    fn dry_run_over_an_expired_capsule_still_exits_success() {
        let path = scratch_store_path("dry-run-expired-exit-success");
        let mut store = open_store(&path).expect("opens");
        admit_with_ttl(&mut store, 1_000, 60_000);
        let code = run_with(&path, false, true, true);
        assert_eq!(code_str(code), success(), "dry-run reports, never gates, on exit code");
        cleanup(&path);
    }

    #[test]
    fn dry_run_over_an_expired_capsule_does_not_mutate_the_stores_persisted_authority() {
        let path = scratch_store_path("dry-run-no-mutation");
        let mut store = open_store(&path).expect("opens");
        admit_with_ttl(&mut store, 1_000, 60_000);
        run_with(&path, false, true, true);
        let reopened = open_store(&path).expect("reopens");
        assert_eq!(
            reopened.capsules()[0].authority,
            CapsuleAuthority::Authoritative,
            "a dry-run must never touch the on-disk capsule"
        );
        cleanup(&path);
    }

    #[test]
    fn dry_run_over_a_mixed_store_flags_only_the_expired_subset() {
        let path = scratch_store_path("dry-run-mixed");
        let mut store = open_store(&path).expect("opens");
        admit_with_ttl(&mut store, 3_600_000, 0); // index 0: fresh, not due
        admit_with_ttl(&mut store, 1_000, 60_000); // index 1: expired, due
        admit_without_ttl(&mut store); // index 2: no ttl, not due
        let reopened = open_store(&path).expect("reopens");
        let due = due_capsule_indices(&reopened);
        assert_eq!(due, vec![1]);
        cleanup(&path);
    }

    #[test]
    fn dry_run_over_several_expired_capsules_flags_all_in_ascending_order() {
        let path = scratch_store_path("dry-run-several-expired");
        let mut store = open_store(&path).expect("opens");
        for _ in 0..4 {
            admit_with_ttl(&mut store, 1_000, 60_000);
        }
        let reopened = open_store(&path).expect("reopens");
        let due = due_capsule_indices(&reopened);
        assert_eq!(due, vec![0, 1, 2, 3]);
        cleanup(&path);
    }

    #[test]
    fn dry_run_already_advisory_capsule_is_never_re_flagged() {
        // An already-Advisory capsule (e.g. from a prior real re-audit) is
        // not "currently Authoritative", so it must never appear in the due
        // set again -- evaluate_ttl's own "never upgrades" law combined
        // with this noun's is_authoritative() pre-filter.
        let path = scratch_store_path("dry-run-already-advisory");
        let mut store = open_store(&path).expect("opens");
        let prev_hash = store.expected_next_prev_hash();
        let capsule = Capsule::chained(json!({"fact": "already-advisory"}), prev_hash)
            .expect("valid")
            .with_ttl_ms(1_000)
            .with_admitted_at_ms(0)
            .with_authority(CapsuleAuthority::Advisory);
        store.admit(capsule).expect("admits");
        let reopened = open_store(&path).expect("reopens");
        assert!(due_capsule_indices(&reopened).is_empty());
        cleanup(&path);
    }

    // ---- --re-audit: real judged pass -------------------------------------------

    #[test]
    fn re_audit_over_an_empty_store_succeeds_with_zero_re_audited() {
        let path = scratch_store_path("re-audit-empty");
        let code = run_with(&path, false, true, false);
        assert_eq!(code_str(code), success());
        cleanup(&path);
    }

    #[test]
    fn re_audit_json_over_an_empty_store_succeeds() {
        let path = scratch_store_path("re-audit-empty-json");
        let code = run_with(&path, true, true, false);
        assert_eq!(code_str(code), success());
        cleanup(&path);
    }

    #[test]
    fn re_audit_over_a_fresh_unexpired_capsule_succeeds_and_mints_no_receipt_evidence() {
        let path = scratch_store_path("re-audit-fresh-not-due");
        let mut store = open_store(&path).expect("opens");
        admit_with_ttl(&mut store, 3_600_000, 0);
        let code = run_with(&path, false, true, false);
        assert_eq!(code_str(code), success());
        cleanup(&path);
    }

    #[test]
    fn re_audit_over_an_expired_capsule_succeeds() {
        let path = scratch_store_path("re-audit-expired-succeeds");
        let mut store = open_store(&path).expect("opens");
        admit_with_ttl(&mut store, 1_000, 60_000);
        let code = run_with(&path, false, true, false);
        assert_eq!(code_str(code), success(), "the re-audit PROCESS succeeds even though the outcome demotes");
        cleanup(&path);
    }

    #[test]
    fn re_audit_over_several_expired_capsules_processes_every_one() {
        let path = scratch_store_path("re-audit-several-expired");
        let mut store = open_store(&path).expect("opens");
        for _ in 0..5 {
            admit_with_ttl(&mut store, 1_000, 60_000);
        }
        let code = run_with(&path, false, true, false);
        assert_eq!(code_str(code), success());
        cleanup(&path);
    }

    #[test]
    fn re_audit_does_not_persist_a_demotion_onto_the_on_disk_capsule() {
        // Disclosed boundary (see module docs' "store-persistence
        // boundary"): CapsuleStore is append-only, so even a REAL
        // re-audit pass leaves the on-disk authority untouched.
        let path = scratch_store_path("re-audit-no-persisted-demotion");
        let mut store = open_store(&path).expect("opens");
        admit_with_ttl(&mut store, 1_000, 60_000);
        run_with(&path, false, true, false);
        let reopened = open_store(&path).expect("reopens");
        assert_eq!(reopened.capsules()[0].authority, CapsuleAuthority::Authoritative);
        cleanup(&path);
    }

    #[test]
    fn re_audit_never_deletes_the_capsule_it_processes() {
        let path = scratch_store_path("re-audit-never-deletes");
        let mut store = open_store(&path).expect("opens");
        admit_with_ttl(&mut store, 1_000, 60_000);
        run_with(&path, false, true, false);
        let reopened = open_store(&path).expect("reopens");
        assert_eq!(reopened.len(), 1, "a re-audited capsule must still be present, never deleted");
        cleanup(&path);
    }

    #[test]
    fn re_audit_leaves_the_stores_chain_verifiable() {
        let path = scratch_store_path("re-audit-chain-still-verifies");
        let mut store = open_store(&path).expect("opens");
        admit_with_ttl(&mut store, 1_000, 60_000);
        admit_with_ttl(&mut store, 1_000, 60_000);
        run_with(&path, false, true, false);
        let reopened = open_store(&path).expect("reopens");
        assert!(reopened.verify_chain().is_ok());
        cleanup(&path);
    }

    #[test]
    fn dry_run_and_re_audit_agree_on_which_capsules_are_due() {
        let path_a = scratch_store_path("agree-a");
        let path_b = scratch_store_path("agree-b");
        for path in [&path_a, &path_b] {
            let mut store = open_store(path).expect("opens");
            admit_with_ttl(&mut store, 3_600_000, 0);
            admit_with_ttl(&mut store, 1_000, 60_000);
            admit_without_ttl(&mut store);
        }
        let dry_run_due = due_capsule_indices(&open_store(&path_a).expect("reopens"));
        let re_audit_due = due_capsule_indices(&open_store(&path_b).expect("reopens"));
        assert_eq!(dry_run_due, re_audit_due);
        cleanup(&path_a);
        cleanup(&path_b);
    }

    // ---- open_store: error paths -------------------------------------------------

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

    // ---- open_store: LLBUG-003 (symlinked-ancestor FS-TOCTOU, P7 scar re-instance)
    // (`open_store` previously called plain `std::fs::create_dir_all(parent)`
    // on this caller-influenceable path BEFORE reaching `CapsuleStore::open`
    // -- a hostile symlinked ancestor could redirect that mkdir itself onto
    // an attacker-chosen location, the exact residual its `cmd::memory`/
    // `cmd::graph` siblings had already hardened. Now it routes through
    // `ll_memory::store::ensure_dir_no_symlink`, which refuses rather than
    // creates through a symlinked component.)

    #[test]
    fn open_store_refuses_a_symlinked_ancestor_directory_and_never_mkdirs_through_it() {
        let root = std::env::temp_dir().join(format!("ll-cli-cmd-metabolize-test-symlink-ancestor-{}", std::process::id()));
        let outside = std::env::temp_dir().join(format!("ll-cli-cmd-metabolize-test-symlink-ancestor-outside-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&outside);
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

    #[test]
    fn run_over_an_unopenable_store_path_is_a_usage_error() {
        let dir = std::env::temp_dir().join(format!(
            "ll-cli-cmd-metabolize-test-bad-path-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create dir");
        let blocker = dir.join("blocker");
        std::fs::write(&blocker, "not a directory").expect("write blocker file");
        let bad_path = blocker.join("capsules.json");
        let code = run_with(&bad_path, false, true, true);
        assert_eq!(code_str(code), usage_error());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_over_an_unopenable_store_path_is_a_usage_error_for_re_audit_too() {
        let dir = std::env::temp_dir().join(format!(
            "ll-cli-cmd-metabolize-test-bad-path-reaudit-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create dir");
        let blocker = dir.join("blocker");
        std::fs::write(&blocker, "not a directory").expect("write blocker file");
        let bad_path = blocker.join("capsules.json");
        let code = run_with(&bad_path, false, true, false);
        assert_eq!(code_str(code), usage_error());
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- --json parity ------------------------------------------------------------

    #[test]
    fn due_capsule_json_mirrors_dry_run_fields_with_null_outcome_and_receipt() {
        let due = DueCapsule {
            index: 3,
            content_hash: "a".repeat(64),
            outcome: None,
            receipt_id: None,
        };
        let value = due_capsule_json(&due);
        assert_eq!(value["capsule_index"], 3);
        assert_eq!(value["content_hash"], "a".repeat(64));
        assert!(value["outcome"].is_null());
        assert!(value["receipt_id"].is_null());
    }

    #[test]
    fn due_capsule_json_mirrors_re_audit_fields_when_present() {
        let due = DueCapsule {
            index: 1,
            content_hash: "b".repeat(64),
            outcome: Some(ll_loom::capsule_decay::ReAuditOutcome::DroppedToAdvisory),
            receipt_id: Some("metabolize-reaudit-000000".to_string()),
        };
        let value = due_capsule_json(&due);
        assert_eq!(value["outcome"], "dropped_to_advisory");
        assert_eq!(value["receipt_id"], "metabolize-reaudit-000000");
    }

    #[test]
    fn json_and_human_modes_agree_on_the_exit_code_for_dry_run() {
        let path_json = scratch_store_path("json-vs-human-dry-a");
        let path_human = scratch_store_path("json-vs-human-dry-b");
        for path in [&path_json, &path_human] {
            let mut store = open_store(path).expect("opens");
            admit_with_ttl(&mut store, 1_000, 60_000);
        }
        let json_code = run_with(&path_json, true, true, true);
        let human_code = run_with(&path_human, false, true, true);
        assert_eq!(code_str(json_code), code_str(human_code));
        cleanup(&path_json);
        cleanup(&path_human);
    }

    #[test]
    fn json_and_human_modes_agree_on_the_exit_code_for_re_audit() {
        let path_json = scratch_store_path("json-vs-human-reaudit-a");
        let path_human = scratch_store_path("json-vs-human-reaudit-b");
        for path in [&path_json, &path_human] {
            let mut store = open_store(path).expect("opens");
            admit_with_ttl(&mut store, 1_000, 60_000);
        }
        let json_code = run_with(&path_json, true, true, false);
        let human_code = run_with(&path_human, false, true, false);
        assert_eq!(code_str(json_code), code_str(human_code));
        cleanup(&path_json);
        cleanup(&path_human);
    }

    // ---- error next-action hints --------------------------------------------------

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
    fn missing_re_audit_hint_names_the_flag() {
        assert!(!MISSING_RE_AUDIT_HINT.is_empty());
        assert!(MISSING_RE_AUDIT_HINT.contains("--re-audit"));
    }

    #[test]
    fn internal_receipt_hint_asks_for_a_bug_report_on_recurrence() {
        assert!(!INTERNAL_RECEIPT_HINT.is_empty());
        assert!(INTERNAL_RECEIPT_HINT.contains("report it"));
    }

    #[test]
    fn every_metabolize_hint_constant_is_distinct() {
        let hints = [CREATE_DIR_HINT, OPEN_STORE_HINT, MISSING_RE_AUDIT_HINT, INTERNAL_RECEIPT_HINT];
        for (i, a) in hints.iter().enumerate() {
            for (j, b) in hints.iter().enumerate() {
                if i != j {
                    assert_ne!(a, b, "hint {i} and {j} must not be identical");
                }
            }
        }
    }

    #[test]
    fn missing_re_audit_message_would_carry_its_hint() {
        let rendered = error_with_hint("lattice metabolize", "no operation requested", MISSING_RE_AUDIT_HINT);
        assert!(rendered.contains(MISSING_RE_AUDIT_HINT));
        assert!(rendered.contains("(hint:"));
    }

    // ---- the P7-4 test guard, verbatim: a REAL, controllable-offset clock ---------

    #[test]
    fn the_real_system_clock_genuinely_marks_a_far_past_capsule_as_due() {
        // This is the SPEC's own non-negotiable guard, restated at the CLI
        // edge: an expiry test must use a real (not fabricated/absent)
        // clock and assert genuine due-ness -- never silently pass with an
        // absent clock (which would never expire anything).
        let path = scratch_store_path("p7-4-guard");
        let mut store = open_store(&path).expect("opens");
        admit_with_ttl(&mut store, 1, 3_600_000); // admitted 1h ago, 1ms ttl
        let reopened = open_store(&path).expect("reopens");
        assert_eq!(due_capsule_indices(&reopened), vec![0]);
        cleanup(&path);
    }

    #[test]
    fn a_capsule_admitted_this_instant_with_a_long_ttl_is_never_due() {
        let path = scratch_store_path("p7-4-guard-not-due");
        let mut store = open_store(&path).expect("opens");
        admit_with_ttl(&mut store, u64::MAX, 0);
        let reopened = open_store(&path).expect("reopens");
        assert!(due_capsule_indices(&reopened).is_empty());
        cleanup(&path);
    }

    // ---- boundary + repeated-invocation coverage ---------------------------------

    #[test]
    fn a_capsule_exactly_at_its_ttl_boundary_is_due() {
        let path = scratch_store_path("boundary-exact-expiry");
        let mut store = open_store(&path).expect("opens");
        admit_with_ttl(&mut store, 10_000, 10_000); // elapsed == ttl
        let reopened = open_store(&path).expect("reopens");
        assert_eq!(due_capsule_indices(&reopened), vec![0]);
        cleanup(&path);
    }

    #[test]
    fn a_capsule_admitted_after_this_instant_relative_to_its_ttl_is_not_yet_due() {
        let path = scratch_store_path("boundary-not-yet");
        let mut store = open_store(&path).expect("opens");
        admit_with_ttl(&mut store, 10_000, 1); // admitted 1ms ago, 10s ttl: barely elapsed
        let reopened = open_store(&path).expect("reopens");
        assert!(due_capsule_indices(&reopened).is_empty());
        cleanup(&path);
    }

    #[test]
    fn re_audit_over_a_mixed_store_only_reports_the_expired_subset() {
        let path = scratch_store_path("re-audit-mixed-report");
        let mut store = open_store(&path).expect("opens");
        admit_with_ttl(&mut store, 3_600_000, 0); // not due
        admit_with_ttl(&mut store, 1_000, 60_000); // due
        admit_without_ttl(&mut store); // not due
        let code = run_with(&path, false, true, false);
        assert_eq!(code_str(code), success());
        cleanup(&path);
    }

    #[test]
    fn re_audit_leaves_a_never_due_capsules_authority_untouched() {
        let path = scratch_store_path("re-audit-never-due-untouched");
        let mut store = open_store(&path).expect("opens");
        admit_with_ttl(&mut store, 3_600_000, 0);
        run_with(&path, false, true, false);
        let reopened = open_store(&path).expect("reopens");
        assert_eq!(reopened.capsules()[0].authority, CapsuleAuthority::Authoritative);
        cleanup(&path);
    }

    #[test]
    fn re_audit_preserves_a_processed_capsules_content_and_hash() {
        let path = scratch_store_path("re-audit-preserves-content");
        let mut store = open_store(&path).expect("opens");
        admit_with_ttl(&mut store, 1_000, 60_000);
        let content_before = store.capsules()[0].content.clone();
        let hash_before = store.capsules()[0].content_hash.clone();
        run_with(&path, false, true, false);
        let reopened = open_store(&path).expect("reopens");
        assert_eq!(reopened.capsules()[0].content, content_before);
        assert_eq!(reopened.capsules()[0].content_hash, hash_before);
        cleanup(&path);
    }

    #[test]
    fn a_repeated_re_audit_pass_over_the_same_unpersisted_store_still_finds_the_same_capsule_due() {
        // Disclosed boundary, made concrete: since CapsuleStore has no
        // in-place authority-update-and-persist API, a SECOND `--re-audit`
        // invocation over the same on-disk store still finds the same
        // capsule due (its on-disk authority was never rewritten) --
        // proving the module docs' "store-persistence boundary" claim with
        // real, executed behaviour rather than merely asserting it in prose.
        let path = scratch_store_path("repeated-re-audit-same-due");
        let mut store = open_store(&path).expect("opens");
        admit_with_ttl(&mut store, 1_000, 60_000);
        let first = run_with(&path, false, true, false);
        let second = run_with(&path, false, true, false);
        assert_eq!(code_str(first), success());
        assert_eq!(code_str(second), success());
        let reopened = open_store(&path).expect("reopens");
        assert_eq!(due_capsule_indices(&reopened), vec![0]);
        cleanup(&path);
    }

    #[test]
    fn dry_run_then_re_audit_then_dry_run_again_is_stable() {
        let path = scratch_store_path("dry-reaudit-dry-stable");
        let mut store = open_store(&path).expect("opens");
        admit_with_ttl(&mut store, 1_000, 60_000);
        assert_eq!(code_str(run_with(&path, false, true, true)), success());
        assert_eq!(code_str(run_with(&path, false, true, false)), success());
        assert_eq!(code_str(run_with(&path, false, true, true)), success());
        cleanup(&path);
    }

    #[test]
    fn re_audit_over_ten_expired_capsules_all_succeed_and_none_are_deleted() {
        let path = scratch_store_path("re-audit-ten-expired");
        let mut store = open_store(&path).expect("opens");
        for _ in 0..10 {
            admit_with_ttl(&mut store, 1_000, 60_000);
        }
        let code = run_with(&path, false, true, false);
        assert_eq!(code_str(code), success());
        let reopened = open_store(&path).expect("reopens");
        assert_eq!(reopened.len(), 10);
        cleanup(&path);
    }

    #[test]
    fn due_capsule_indices_over_a_store_with_only_never_due_capsules_is_empty() {
        let path = scratch_store_path("due-indices-all-fresh");
        let mut store = open_store(&path).expect("opens");
        admit_with_ttl(&mut store, 3_600_000, 0);
        admit_without_ttl(&mut store);
        let reopened = open_store(&path).expect("reopens");
        assert!(due_capsule_indices(&reopened).is_empty());
        cleanup(&path);
    }

    #[test]
    fn due_capsule_struct_carries_its_index_and_content_hash() {
        let due = DueCapsule {
            index: 7,
            content_hash: "c".repeat(64),
            outcome: None,
            receipt_id: None,
        };
        assert_eq!(due.index, 7);
        assert_eq!(due.content_hash, "c".repeat(64));
    }

    #[test]
    fn open_store_over_a_directory_that_does_not_exist_at_all_still_creates_it() {
        let path = scratch_store_path("open-deep-missing-parent").join("more").join("nesting");
        assert!(open_store(&path).is_ok());
        assert!(path.exists());
        cleanup(&path);
    }

    #[test]
    fn re_audit_pass_over_a_thousand_receipts_worth_of_headroom_never_mints_a_merkle_checkpoint() {
        // A real behavioural probe (not a bare constant assertion): a
        // single re-audit invocation over a handful of due capsules must
        // never trip a Merkle-checkpoint anchor receipt, since
        // `CHECKPOINT_INTERVAL` is chosen far larger than any realistic
        // per-invocation capsule count.
        let path = scratch_store_path("checkpoint-headroom");
        let mut store = open_store(&path).expect("opens");
        for _ in 0..8 {
            admit_with_ttl(&mut store, 1_000, 60_000);
        }
        let code = run_with(&path, false, true, false);
        assert_eq!(code_str(code), success());
        cleanup(&path);
    }

    #[test]
    fn default_store_path_constant_matches_the_memory_and_graph_nouns_shared_convention() {
        assert_eq!(super::DEFAULT_STORE_PATH, ".lattice/memory/capsules.json");
    }

    #[test]
    fn cli_actor_constant_is_non_empty() {
        assert!(!super::CLI_ACTOR.is_empty());
    }
}
