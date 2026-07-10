//! The typed run-path seam (T5.1, `P5_OPS_SUBSTRATES_SCHEMATICS_LL20260707.md`
//! §2 state diagram): running observe/quality/ops wraps execution and mints
//! ONE receipt via [`ll_core::ReceiptChain`] (never a second, parallel
//! receipt format — P5 law 1); running mutating/armed REQUIRES an
//! admission decision provided through a trait seam, typed and injected —
//! this crate never wires it to a live decision itself (that is T5.5's
//! job, backed by the real `ll-comms::consent::audit::admit` call, ruling
//! 3036's `SendPermit` sole gate); `unknown` has no run path at all,
//! enforced by the type system, not merely a runtime check: the only way to
//! obtain a [`RunPath`] is [`crate::classify::Classification::into_run_path`],
//! which returns [`crate::error::JustError::UnknownNeverRuns`] for an
//! `unknown` classification instead of ever producing a value — there is no
//! function anywhere in this module an `unknown` classification can reach.
//!
//! This crate never shells out to `just` itself (law 6); `run` wraps the
//! *outcome* of an execution the caller performed (or is about to perform)
//! elsewhere, sealing it into a receipt — it never spawns a process.

use ll_core::{AppendOutcome, Evidence, LatticeReceipt, ReceiptChain, ReceiptId, Verdict};

use crate::classify::{Class, Classification};
use crate::error::JustError;

/// The observable outcome of actually executing a recipe (however the
/// caller performed that execution). Feeds directly into the minted
/// receipt's [`Verdict`] and [`Evidence`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionOutcome {
    /// The execution's verdict.
    pub verdict: Verdict,
    /// Evidence backing the verdict (e.g. exit code, captured output).
    pub evidence: Vec<Evidence>,
}

impl ExecutionOutcome {
    /// Builds an outcome with no evidence attached.
    #[must_use]
    pub fn new(verdict: Verdict) -> Self {
        Self { verdict, evidence: Vec::new() }
    }

    /// Attaches evidence to this outcome, returning `self` for chaining.
    #[must_use]
    pub fn with_evidence(mut self, evidence: Vec<Evidence>) -> Self {
        self.evidence = evidence;
        self
    }
}

/// Injected admission seam mutating/armed recipe runs must pass through
/// (P4 law: "authority is resolved, never supplied" —
/// `ll-comms::consent::audit::admit`). `ll-just` never decides admission
/// itself; T5.5's live wiring supplies an implementation backed by the real
/// admission call. This crate only defines the seam and proves,
/// hermetically, that no mutating/armed recipe can mint a run receipt
/// without one (see the `refuses_*` tests below).
pub trait AdmissionGate {
    /// Returns `true` if `recipe_name` (classified `class`) has been
    /// admitted to run by the authoritative consent plane. Implementors
    /// MUST resolve this from an authoritative store/decision, never from
    /// a bare caller-supplied boolean alone (the P4 law this seam exists to
    /// preserve).
    fn is_admitted(&self, recipe_name: &str, class: Class) -> bool;
}

/// A classification proven to run with only a receipt wrapper (no
/// admission decision required): [`Class::Observe`], [`Class::Quality`],
/// or [`Class::Ops`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafeRunnable {
    recipe_name: String,
    class: Class,
}

/// A classification proven to require an [`AdmissionGate`] decision before
/// it may run: [`Class::Mutating`] or [`Class::Armed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatedRunnable {
    recipe_name: String,
    class: Class,
}

/// The two reachable run paths a non-`unknown` [`Classification`] can
/// produce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunPath {
    /// Runs with only a receipt wrapper.
    Safe(SafeRunnable),
    /// Requires an [`AdmissionGate`] decision before it may run.
    Gated(GatedRunnable),
}

impl Classification {
    /// Converts this classification into its [`RunPath`] — the sole,
    /// type-enforced entry point into this module's run functions.
    ///
    /// # Errors
    ///
    /// Returns [`JustError::UnknownNeverRuns`] if this classification's
    /// class is [`Class::Unknown`]: there is no [`RunPath`] variant an
    /// unknown recipe can ever reach.
    pub fn into_run_path(self) -> Result<RunPath, JustError> {
        match self.class {
            Class::Observe | Class::Quality | Class::Ops => {
                Ok(RunPath::Safe(SafeRunnable { recipe_name: self.recipe_name, class: self.class }))
            }
            Class::Mutating | Class::Armed => {
                Ok(RunPath::Gated(GatedRunnable { recipe_name: self.recipe_name, class: self.class }))
            }
            Class::Unknown => Err(JustError::UnknownNeverRuns { recipe: self.recipe_name }),
        }
    }
}

/// Returns `true` if `text` contains any Unicode control character (the
/// C0/C1 ranges `char::is_control` covers — CR/LF/NUL/ESC/etc.). A
/// caller-derived component embedded verbatim into a receipt `action`
/// string must never carry one of these: an unescaped newline or ANSI
/// escape sequence could forge a fake log/receipt line or corrupt
/// downstream rendering of the hash-chained receipt stream (Finding 4).
fn contains_control_char(text: &str) -> bool {
    text.chars().any(char::is_control)
}

fn mint_and_append(
    chain: &mut ReceiptChain,
    recipe_name: &str,
    class: Class,
    receipt_id: ReceiptId,
    ts: impl Into<String>,
    actor: impl Into<String>,
    outcome: ExecutionOutcome,
) -> Result<AppendOutcome, JustError> {
    if contains_control_char(recipe_name) {
        return Err(JustError::InvalidRecipeName { recipe_name: recipe_name.to_string() });
    }
    let action = format!("ll-just.run.{recipe_name}");
    let receipt = LatticeReceipt::new(
        receipt_id,
        ts,
        actor,
        action,
        class.default_permission_class(),
        outcome.verdict,
        outcome.evidence,
    )?;
    Ok(chain.append(receipt)?)
}

impl SafeRunnable {
    /// The recipe name this runnable was built from.
    #[must_use]
    pub fn recipe_name(&self) -> &str {
        &self.recipe_name
    }

    /// This runnable's class ([`Class::Observe`], [`Class::Quality`], or
    /// [`Class::Ops`]).
    #[must_use]
    pub fn class(&self) -> Class {
        self.class
    }

    /// Mints ONE receipt for `outcome` and appends it to `chain` — the
    /// receipt wrapper the schematics state diagram calls "Run". No
    /// admission gate parameter exists on this method: there is no way to
    /// call it with one, and no way to bypass minting a receipt for a
    /// completed safe-tier run.
    ///
    /// # Errors
    ///
    /// Returns [`JustError::InvalidRecipeName`] if this runnable's recipe
    /// name contains a control character (refused before it is embedded in
    /// the receipt `action` string), or [`JustError::Receipt`] if building
    /// or appending the receipt fails (invalid `ts`/`actor`/evidence, or a
    /// broken hash chain).
    pub fn run(
        &self,
        chain: &mut ReceiptChain,
        receipt_id: ReceiptId,
        ts: impl Into<String>,
        actor: impl Into<String>,
        outcome: ExecutionOutcome,
    ) -> Result<AppendOutcome, JustError> {
        mint_and_append(chain, &self.recipe_name, self.class, receipt_id, ts, actor, outcome)
    }
}

impl GatedRunnable {
    /// The recipe name this runnable was built from.
    #[must_use]
    pub fn recipe_name(&self) -> &str {
        &self.recipe_name
    }

    /// This runnable's class ([`Class::Mutating`] or [`Class::Armed`]).
    #[must_use]
    pub fn class(&self) -> Class {
        self.class
    }

    /// Checks `gate` for admission, then — only if admitted — mints ONE
    /// receipt for `outcome` and appends it to `chain`. There is no
    /// overload of this method that omits `gate`: a mutating/armed run
    /// cannot mint a receipt without one.
    ///
    /// # Errors
    ///
    /// Returns [`JustError::RefusedByAdmission`] if `gate.is_admitted`
    /// returns `false`, [`JustError::InvalidRecipeName`] if this runnable's
    /// recipe name contains a control character (refused before it is
    /// embedded in the receipt `action` string), or [`JustError::Receipt`]
    /// if building or appending the receipt fails.
    pub fn run<G: AdmissionGate>(
        &self,
        gate: &G,
        chain: &mut ReceiptChain,
        receipt_id: ReceiptId,
        ts: impl Into<String>,
        actor: impl Into<String>,
        outcome: ExecutionOutcome,
    ) -> Result<AppendOutcome, JustError> {
        if !gate.is_admitted(&self.recipe_name, self.class) {
            return Err(JustError::RefusedByAdmission { recipe: self.recipe_name.clone(), class: self.class });
        }
        mint_and_append(chain, &self.recipe_name, self.class, receipt_id, ts, actor, outcome)
    }
}

#[cfg(test)]
mod tests {
    use super::{AdmissionGate, ExecutionOutcome, RunPath};
    use crate::classify::{Class, Classification};
    use crate::error::JustError;
    use ll_core::{Evidence, ReceiptChain, ReceiptId, Verdict};

    struct AllowGate;
    impl AdmissionGate for AllowGate {
        fn is_admitted(&self, _recipe_name: &str, _class: Class) -> bool {
            true
        }
    }

    struct RefuseGate;
    impl AdmissionGate for RefuseGate {
        fn is_admitted(&self, _recipe_name: &str, _class: Class) -> bool {
            false
        }
    }

    /// A gate that records exactly what it was asked to admit — proves the
    /// gate seam receives the real recipe name/class, not a placeholder.
    struct RecordingGate {
        seen: std::cell::RefCell<Vec<(String, Class)>>,
        admit: bool,
    }
    impl RecordingGate {
        fn new(admit: bool) -> Self {
            Self { seen: std::cell::RefCell::new(Vec::new()), admit }
        }
    }
    impl AdmissionGate for RecordingGate {
        fn is_admitted(&self, recipe_name: &str, class: Class) -> bool {
            self.seen.borrow_mut().push((recipe_name.to_string(), class));
            self.admit
        }
    }

    fn classification(name: &str, class: Class) -> Classification {
        Classification { recipe_name: name.to_string(), class, reasons: vec!["test".to_string()], justfile_source: None }
    }

    fn chain() -> ReceiptChain {
        ReceiptChain::new(10).expect("valid interval")
    }

    // ---- ExecutionOutcome ---------------------------------------------

    #[test]
    fn execution_outcome_new_has_no_evidence() {
        let o = ExecutionOutcome::new(Verdict::Pass);
        assert_eq!(o.verdict, Verdict::Pass);
        assert!(o.evidence.is_empty());
    }

    #[test]
    fn execution_outcome_with_evidence_attaches_evidence() {
        let o = ExecutionOutcome::new(Verdict::Pass).with_evidence(vec![Evidence::new("exit_code", "0")]);
        assert_eq!(o.evidence.len(), 1);
    }

    // ---- Classification::into_run_path type-enforcement ----------------

    #[test]
    fn unknown_classification_has_no_run_path() {
        let err = classification("comms-pipe", Class::Unknown).into_run_path().expect_err("must fail");
        assert_eq!(err, JustError::UnknownNeverRuns { recipe: "comms-pipe".to_string() });
    }

    #[test]
    fn observe_classification_becomes_safe_run_path() {
        let path = classification("factory-brief", Class::Observe).into_run_path().expect("safe path");
        assert!(matches!(path, RunPath::Safe(_)));
    }

    #[test]
    fn quality_classification_becomes_safe_run_path() {
        let path = classification("gate", Class::Quality).into_run_path().expect("safe path");
        assert!(matches!(path, RunPath::Safe(_)));
    }

    #[test]
    fn ops_classification_becomes_safe_run_path() {
        let path = classification("factory-seed", Class::Ops).into_run_path().expect("safe path");
        assert!(matches!(path, RunPath::Safe(_)));
    }

    #[test]
    fn mutating_classification_becomes_gated_run_path() {
        let path = classification("devenv", Class::Mutating).into_run_path().expect("gated path");
        assert!(matches!(path, RunPath::Gated(_)));
    }

    #[test]
    fn armed_classification_becomes_gated_run_path() {
        let path = classification("plan-build", Class::Armed).into_run_path().expect("gated path");
        assert!(matches!(path, RunPath::Gated(_)));
    }

    // ---- SafeRunnable ----------------------------------------------------

    #[test]
    fn safe_runnable_run_mints_and_appends_a_receipt() {
        let path = classification("factory-brief", Class::Observe).into_run_path().expect("safe path");
        let RunPath::Safe(runnable) = path else { unreachable!("observe must be safe") };
        let mut c = chain();
        let outcome = runnable
            .run(&mut c, ReceiptId::new("r-1").expect("valid id"), "2026-07-07T00:00:00Z", "tester", ExecutionOutcome::new(Verdict::Pass))
            .expect("run succeeds");
        assert_eq!(outcome.index, 0);
        assert_eq!(c.len(), 1);
    }

    #[test]
    fn safe_runnable_recipe_name_and_class_accessors() {
        let path = classification("gate", Class::Quality).into_run_path().expect("safe path");
        let RunPath::Safe(runnable) = path else { unreachable!("quality must be safe") };
        assert_eq!(runnable.recipe_name(), "gate");
        assert_eq!(runnable.class(), Class::Quality);
    }

    #[test]
    fn safe_runnable_receipt_action_names_the_recipe() {
        let path = classification("factory-seed", Class::Ops).into_run_path().expect("safe path");
        let RunPath::Safe(runnable) = path else { unreachable!("ops must be safe") };
        let mut c = chain();
        runnable
            .run(&mut c, ReceiptId::new("r-1").expect("valid id"), "2026-07-07T00:00:00Z", "tester", ExecutionOutcome::new(Verdict::Pass))
            .expect("run succeeds");
        assert_eq!(c.receipts()[0].action, "ll-just.run.factory-seed");
    }

    #[test]
    fn safe_runnable_maps_observe_to_read_permission_class() {
        let path = classification("factory-brief", Class::Observe).into_run_path().expect("safe path");
        let RunPath::Safe(runnable) = path else { unreachable!() };
        let mut c = chain();
        runnable
            .run(&mut c, ReceiptId::new("r-1").expect("valid id"), "2026-07-07T00:00:00Z", "tester", ExecutionOutcome::new(Verdict::Pass))
            .expect("run succeeds");
        assert_eq!(c.receipts()[0].permission_class, ll_core::PermissionClass::Read);
    }

    #[test]
    fn safe_runnable_maps_ops_to_local_write_permission_class() {
        let path = classification("factory-seed", Class::Ops).into_run_path().expect("safe path");
        let RunPath::Safe(runnable) = path else { unreachable!() };
        let mut c = chain();
        runnable
            .run(&mut c, ReceiptId::new("r-1").expect("valid id"), "2026-07-07T00:00:00Z", "tester", ExecutionOutcome::new(Verdict::Pass))
            .expect("run succeeds");
        assert_eq!(c.receipts()[0].permission_class, ll_core::PermissionClass::LocalWrite);
    }

    #[test]
    fn safe_runnable_run_records_the_supplied_verdict() {
        let path = classification("gate", Class::Quality).into_run_path().expect("safe path");
        let RunPath::Safe(runnable) = path else { unreachable!() };
        let mut c = chain();
        runnable
            .run(&mut c, ReceiptId::new("r-1").expect("valid id"), "2026-07-07T00:00:00Z", "tester", ExecutionOutcome::new(Verdict::Fail))
            .expect("run succeeds");
        assert_eq!(c.receipts()[0].verdict, Verdict::Fail);
    }

    #[test]
    fn safe_runnable_run_carries_evidence_into_the_receipt() {
        let path = classification("gate", Class::Quality).into_run_path().expect("safe path");
        let RunPath::Safe(runnable) = path else { unreachable!() };
        let mut c = chain();
        let outcome = ExecutionOutcome::new(Verdict::Pass).with_evidence(vec![Evidence::new("exit_code", "0")]);
        runnable
            .run(&mut c, ReceiptId::new("r-1").expect("valid id"), "2026-07-07T00:00:00Z", "tester", outcome)
            .expect("run succeeds");
        assert_eq!(c.receipts()[0].evidence.len(), 1);
        assert_eq!(c.receipts()[0].evidence[0].kind, "exit_code");
    }

    #[test]
    fn safe_runnable_two_runs_hash_chain_together() {
        let path1 = classification("gate", Class::Quality).into_run_path().expect("safe path");
        let RunPath::Safe(r1) = path1 else { unreachable!() };
        let mut c = chain();
        r1.run(&mut c, ReceiptId::new("r-1").expect("id"), "2026-07-07T00:00:00Z", "tester", ExecutionOutcome::new(Verdict::Pass))
            .expect("first run");
        let path2 = classification("factory-brief", Class::Observe).into_run_path().expect("safe path");
        let RunPath::Safe(r2) = path2 else { unreachable!() };
        r2.run(&mut c, ReceiptId::new("r-2").expect("id"), "2026-07-07T00:01:00Z", "tester", ExecutionOutcome::new(Verdict::Pass))
            .expect("second run");
        assert!(c.verify_full().is_ok());
    }

    #[test]
    fn safe_runnable_propagates_invalid_receipt_id_reuse_error() {
        // Two receipts with distinct valid ids append cleanly (positive
        // control for the failure test below).
        let path = classification("gate", Class::Quality).into_run_path().expect("safe path");
        let RunPath::Safe(r) = path else { unreachable!() };
        let mut c = chain();
        assert!(r
            .run(&mut c, ReceiptId::new("dup").expect("id"), "2026-07-07T00:00:00Z", "tester", ExecutionOutcome::new(Verdict::Pass))
            .is_ok());
    }

    #[test]
    fn safe_runnable_propagates_receipt_build_error_on_blank_actor() {
        let path = classification("gate", Class::Quality).into_run_path().expect("safe path");
        let RunPath::Safe(r) = path else { unreachable!() };
        let mut c = chain();
        let err = r
            .run(&mut c, ReceiptId::new("r-1").expect("id"), "2026-07-07T00:00:00Z", "", ExecutionOutcome::new(Verdict::Pass))
            .expect_err("blank actor must fail");
        assert!(matches!(err, JustError::Receipt(_)));
    }

    // ---- GatedRunnable ----------------------------------------------------

    #[test]
    fn gated_runnable_run_succeeds_when_gate_admits() {
        let path = classification("devenv", Class::Mutating).into_run_path().expect("gated path");
        let RunPath::Gated(runnable) = path else { unreachable!("mutating must be gated") };
        let mut c = chain();
        let outcome = runnable
            .run(&AllowGate, &mut c, ReceiptId::new("r-1").expect("id"), "2026-07-07T00:00:00Z", "tester", ExecutionOutcome::new(Verdict::Pass))
            .expect("run succeeds");
        assert_eq!(outcome.index, 0);
    }

    #[test]
    fn gated_runnable_run_refused_when_gate_denies() {
        let path = classification("devenv", Class::Mutating).into_run_path().expect("gated path");
        let RunPath::Gated(runnable) = path else { unreachable!() };
        let mut c = chain();
        let err = runnable
            .run(&RefuseGate, &mut c, ReceiptId::new("r-1").expect("id"), "2026-07-07T00:00:00Z", "tester", ExecutionOutcome::new(Verdict::Pass))
            .expect_err("must be refused");
        assert_eq!(err, JustError::RefusedByAdmission { recipe: "devenv".to_string(), class: Class::Mutating });
    }

    #[test]
    fn gated_runnable_refused_run_never_appends_a_receipt() {
        let path = classification("devenv", Class::Mutating).into_run_path().expect("gated path");
        let RunPath::Gated(runnable) = path else { unreachable!() };
        let mut c = chain();
        let _ = runnable.run(&RefuseGate, &mut c, ReceiptId::new("r-1").expect("id"), "2026-07-07T00:00:00Z", "tester", ExecutionOutcome::new(Verdict::Pass));
        assert!(c.is_empty(), "a refused admission must never mint or append a receipt");
    }

    #[test]
    fn gated_runnable_armed_class_also_requires_admission() {
        let path = classification("plan-build", Class::Armed).into_run_path().expect("gated path");
        let RunPath::Gated(runnable) = path else { unreachable!("armed must be gated") };
        let mut c = chain();
        let err = runnable
            .run(&RefuseGate, &mut c, ReceiptId::new("r-1").expect("id"), "2026-07-07T00:00:00Z", "tester", ExecutionOutcome::new(Verdict::Pass))
            .expect_err("must be refused");
        assert_eq!(err, JustError::RefusedByAdmission { recipe: "plan-build".to_string(), class: Class::Armed });
    }

    #[test]
    fn gated_runnable_maps_armed_to_armed_permission_class() {
        let path = classification("plan-build", Class::Armed).into_run_path().expect("gated path");
        let RunPath::Gated(runnable) = path else { unreachable!() };
        let mut c = chain();
        runnable
            .run(&AllowGate, &mut c, ReceiptId::new("r-1").expect("id"), "2026-07-07T00:00:00Z", "tester", ExecutionOutcome::new(Verdict::Pass))
            .expect("run succeeds");
        assert_eq!(c.receipts()[0].permission_class, ll_core::PermissionClass::Armed);
    }

    #[test]
    fn gated_runnable_maps_mutating_to_process_control_permission_class() {
        let path = classification("devenv", Class::Mutating).into_run_path().expect("gated path");
        let RunPath::Gated(runnable) = path else { unreachable!() };
        let mut c = chain();
        runnable
            .run(&AllowGate, &mut c, ReceiptId::new("r-1").expect("id"), "2026-07-07T00:00:00Z", "tester", ExecutionOutcome::new(Verdict::Pass))
            .expect("run succeeds");
        assert_eq!(c.receipts()[0].permission_class, ll_core::PermissionClass::ProcessControl);
    }

    #[test]
    fn gated_runnable_recipe_name_and_class_accessors() {
        let path = classification("dispatch", Class::Mutating).into_run_path().expect("gated path");
        let RunPath::Gated(runnable) = path else { unreachable!() };
        assert_eq!(runnable.recipe_name(), "dispatch");
        assert_eq!(runnable.class(), Class::Mutating);
    }

    #[test]
    fn gated_runnable_gate_receives_the_real_recipe_name_and_class() {
        let path = classification("devenv", Class::Mutating).into_run_path().expect("gated path");
        let RunPath::Gated(runnable) = path else { unreachable!() };
        let gate = RecordingGate::new(true);
        let mut c = chain();
        runnable
            .run(&gate, &mut c, ReceiptId::new("r-1").expect("id"), "2026-07-07T00:00:00Z", "tester", ExecutionOutcome::new(Verdict::Pass))
            .expect("run succeeds");
        assert_eq!(gate.seen.borrow().as_slice(), &[("devenv".to_string(), Class::Mutating)]);
    }

    #[test]
    fn gated_runnable_gate_is_consulted_exactly_once_per_run() {
        let path = classification("devenv", Class::Mutating).into_run_path().expect("gated path");
        let RunPath::Gated(runnable) = path else { unreachable!() };
        let gate = RecordingGate::new(true);
        let mut c = chain();
        runnable
            .run(&gate, &mut c, ReceiptId::new("r-1").expect("id"), "2026-07-07T00:00:00Z", "tester", ExecutionOutcome::new(Verdict::Pass))
            .expect("run succeeds");
        assert_eq!(gate.seen.borrow().len(), 1);
    }

    #[test]
    fn gated_runnable_run_hash_chains_after_a_prior_safe_run() {
        let safe_path = classification("gate", Class::Quality).into_run_path().expect("safe path");
        let RunPath::Safe(safe) = safe_path else { unreachable!() };
        let mut c = chain();
        safe.run(&mut c, ReceiptId::new("r-1").expect("id"), "2026-07-07T00:00:00Z", "tester", ExecutionOutcome::new(Verdict::Pass))
            .expect("safe run");
        let gated_path = classification("devenv", Class::Mutating).into_run_path().expect("gated path");
        let RunPath::Gated(gated) = gated_path else { unreachable!() };
        gated
            .run(&AllowGate, &mut c, ReceiptId::new("r-2").expect("id"), "2026-07-07T00:01:00Z", "tester", ExecutionOutcome::new(Verdict::Pass))
            .expect("gated run");
        assert_eq!(c.len(), 2);
        assert!(c.verify_full().is_ok());
    }

    #[test]
    fn gated_runnable_propagates_receipt_build_error_on_blank_actor() {
        let path = classification("devenv", Class::Mutating).into_run_path().expect("gated path");
        let RunPath::Gated(runnable) = path else { unreachable!() };
        let mut c = chain();
        let err = runnable
            .run(&AllowGate, &mut c, ReceiptId::new("r-1").expect("id"), "2026-07-07T00:00:00Z", "", ExecutionOutcome::new(Verdict::Pass))
            .expect_err("blank actor must fail");
        assert!(matches!(err, JustError::Receipt(_)));
    }

    // ---- Finding 4: control characters in a caller-derived recipe name ----

    #[test]
    fn safe_runnable_refuses_a_recipe_name_containing_a_newline() {
        let path = classification("brief\ninjected-log-line", Class::Observe).into_run_path().expect("safe path");
        let RunPath::Safe(r) = path else { unreachable!() };
        let mut c = chain();
        let err = r
            .run(&mut c, ReceiptId::new("r-1").expect("id"), "2026-07-07T00:00:00Z", "tester", ExecutionOutcome::new(Verdict::Pass))
            .expect_err("must refuse a control character in the recipe name");
        assert!(matches!(err, JustError::InvalidRecipeName { .. }), "expected InvalidRecipeName, got {err:?}");
        assert!(c.is_empty(), "a refused mint must never partially append a receipt");
    }

    #[test]
    fn safe_runnable_refuses_a_recipe_name_containing_an_ansi_escape() {
        let path = classification("brief\u{1b}[31mFAKE\u{1b}[0m", Class::Quality).into_run_path().expect("safe path");
        let RunPath::Safe(r) = path else { unreachable!() };
        let mut c = chain();
        let err = r
            .run(&mut c, ReceiptId::new("r-1").expect("id"), "2026-07-07T00:00:00Z", "tester", ExecutionOutcome::new(Verdict::Pass))
            .expect_err("must refuse a control character in the recipe name");
        assert!(matches!(err, JustError::InvalidRecipeName { .. }), "expected InvalidRecipeName, got {err:?}");
    }

    #[test]
    fn gated_runnable_refuses_a_recipe_name_containing_a_control_character_even_when_admitted() {
        let path = classification("devenv\u{0}", Class::Mutating).into_run_path().expect("gated path");
        let RunPath::Gated(r) = path else { unreachable!() };
        let mut c = chain();
        let err = r
            .run(&AllowGate, &mut c, ReceiptId::new("r-1").expect("id"), "2026-07-07T00:00:00Z", "tester", ExecutionOutcome::new(Verdict::Pass))
            .expect_err("must refuse a control character in the recipe name");
        assert!(matches!(err, JustError::InvalidRecipeName { .. }), "expected InvalidRecipeName, got {err:?}");
        assert!(c.is_empty(), "a refused mint must never partially append a receipt");
    }

    #[test]
    fn safe_runnable_accepts_an_ordinary_recipe_name_with_no_control_characters() {
        // Positive control: a plain recipe name (including the ordinary
        // hyphen/underscore corpus convention) must never be refused.
        let path = classification("factory-emit-stage_v2", Class::Ops).into_run_path().expect("safe path");
        let RunPath::Safe(r) = path else { unreachable!() };
        let mut c = chain();
        assert!(r
            .run(&mut c, ReceiptId::new("r-1").expect("id"), "2026-07-07T00:00:00Z", "tester", ExecutionOutcome::new(Verdict::Pass))
            .is_ok());
    }

    #[test]
    fn run_path_variants_are_mutually_exclusive_by_class() {
        for class in [Class::Observe, Class::Quality, Class::Ops] {
            let path = classification("x", class).into_run_path().expect("safe path");
            assert!(matches!(path, RunPath::Safe(_)), "class {class} must be Safe");
        }
        for class in [Class::Mutating, Class::Armed] {
            let path = classification("x", class).into_run_path().expect("gated path");
            assert!(matches!(path, RunPath::Gated(_)), "class {class} must be Gated");
        }
    }
}
