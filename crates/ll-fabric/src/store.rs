//! [`FabricStore`] — the on-disk `.lattice/fabric/patterns` fixture bundle:
//! a pattern inventory and its pin set, loaded together from one root
//! directory. This is the shape a CLI/daemon front door (T5.5) actually
//! needs: "load everything under `.lattice/fabric/patterns`, resolve a
//! pattern by name, dry-run or run it."

use std::path::{Path, PathBuf};

use ll_core::{ReceiptChain, ReceiptId};

use crate::context::RunContext;
use crate::error::FabricError;
use crate::inventory::{PatternInventory, PINS_FILENAME};
use crate::model::ModelInvoker;
use crate::pattern::Pattern;
use crate::pins::{PinSet, PinStatus};
use crate::runner::{self, DryRunPlan, ReceiptMeta, RunOutcome};

/// A loaded `.lattice/fabric/patterns` bundle: the pattern inventory plus
/// its pin set, both scanned from the same root directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FabricStore {
    inventory: PatternInventory,
    pins: PinSet,
    patterns_dir: PathBuf,
}

impl FabricStore {
    /// Loads a [`FabricStore`] from `patterns_dir`: scans it for
    /// `<name>.pattern.md` pattern files ([`PatternInventory::scan_dir`])
    /// and loads its `pins.toml` ([`PinSet::load`]). A missing directory (or
    /// a missing `pins.toml` within an existing one) is an honest empty
    /// state, not an error.
    ///
    /// # Errors
    ///
    /// Returns [`FabricError::Inventory`] if `patterns_dir` exists but
    /// cannot be listed/read, or [`FabricError::Pin`] if `pins.toml` exists
    /// but cannot be read/parsed.
    pub fn load(patterns_dir: &Path) -> Result<Self, FabricError> {
        let inventory = PatternInventory::scan_dir(patterns_dir)?;
        let pins_path = patterns_dir.join(PINS_FILENAME);
        let pins = PinSet::load(&pins_path)?;
        Ok(Self {
            inventory,
            pins,
            patterns_dir: patterns_dir.to_path_buf(),
        })
    }

    /// Returns the root directory this store was loaded from.
    #[must_use]
    pub fn patterns_dir(&self) -> &Path {
        &self.patterns_dir
    }

    /// Returns this store's pattern inventory.
    #[must_use]
    pub fn inventory(&self) -> &PatternInventory {
        &self.inventory
    }

    /// Returns this store's pin set.
    #[must_use]
    pub fn pins(&self) -> &PinSet {
        &self.pins
    }

    /// Returns the named pattern, if present in the inventory.
    #[must_use]
    pub fn pattern(&self, name: &str) -> Option<&Pattern> {
        self.inventory.get(name)
    }

    fn require_pattern(&self, name: &str) -> Result<&Pattern, FabricError> {
        self.inventory.get(name).ok_or_else(|| FabricError::UnknownPattern(name.to_string()))
    }

    /// Resolves and gate-checks the named pattern against this store's pin
    /// set, without invoking any model. See [`crate::runner::gate_check`].
    ///
    /// # Errors
    ///
    /// Returns [`FabricError::UnknownPattern`] if `name` is not in the
    /// inventory, or [`FabricError::ScannerDefect`] under
    /// [`crate::runner::gate_check`]'s own condition.
    pub fn gate_check(&self, name: &str, context: RunContext) -> Result<PinStatus, FabricError> {
        let pattern = self.require_pattern(name)?;
        runner::gate_check(pattern, &self.pins, context)
    }

    /// Renders a dry-run plan for the named pattern. See
    /// [`crate::runner::dry_run`].
    ///
    /// # Errors
    ///
    /// Returns [`FabricError::UnknownPattern`] if `name` is not in the
    /// inventory, or [`FabricError::ScannerDefect`] under
    /// [`crate::runner::dry_run`]'s own condition.
    pub fn dry_run(&self, name: &str, context: RunContext, input: &[u8]) -> Result<DryRunPlan, FabricError> {
        let pattern = self.require_pattern(name)?;
        runner::dry_run(pattern, &self.pins, context, input)
    }

    /// Executes a live run of the named pattern. See
    /// [`crate::runner::run`].
    ///
    /// # Errors
    ///
    /// Returns [`FabricError::UnknownPattern`] if `name` is not in the
    /// inventory, or any error [`crate::runner::run`] itself returns.
    pub fn run<M: ModelInvoker>(
        &self,
        name: &str,
        context: RunContext,
        input: &[u8],
        model: &M,
        chain: &mut ReceiptChain,
        meta: ReceiptMeta,
    ) -> Result<RunOutcome, FabricError> {
        let pattern = self.require_pattern(name)?;
        runner::run(pattern, &self.pins, context, input, model, chain, meta)
    }
}

/// Builds a [`ReceiptMeta`] with a fresh [`ReceiptId`] — a small convenience
/// for callers that do not need to control the receipt id/timestamp/actor
/// individually (T5.5's CLI wiring will supply its own real timestamps and
/// actor identity; this exists mainly to keep this crate's own tests and
/// small examples concise).
///
/// # Errors
///
/// Returns [`ll_core::CoreError`] if `id` fails [`ReceiptId::new`]'s
/// validation.
pub fn receipt_meta(id: &str, ts: impl Into<String>, actor: impl Into<String>) -> Result<ReceiptMeta, ll_core::CoreError> {
    Ok(ReceiptMeta::new(ReceiptId::new(id)?, ts, actor))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use ll_core::ReceiptChain;

    use super::{receipt_meta, FabricStore};
    use crate::context::RunContext;
    use crate::error::FabricError;
    use crate::inventory::PATTERN_EXTENSION;
    use crate::model::RecordedModel;

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn unique_dir(label: &str) -> std::path::PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("ll-fabric-store-test-{label}-{n}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create unique test dir");
        dir
    }

    fn cleanup(dir: &std::path::Path) {
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn load_of_missing_dir_yields_empty_store() {
        let dir = unique_dir("missing").join("nope");
        let store = FabricStore::load(&dir).expect("missing dir is not an error");
        assert!(store.inventory().is_empty());
        assert!(store.pins().is_empty());
    }

    #[test]
    fn load_scans_patterns_and_pins_together() {
        let dir = unique_dir("basic");
        let body = "Summarize the input.";
        std::fs::write(dir.join(format!("summarize.{PATTERN_EXTENSION}")), body).expect("writes fixture");
        let hash = crate::hashutil::content_hash(body.as_bytes());
        std::fs::write(dir.join("pins.toml"), format!("[pins]\nsummarize = \"{hash}\"\n")).expect("writes pins");

        let store = FabricStore::load(&dir).expect("loads");
        cleanup(&dir);

        assert_eq!(store.inventory().len(), 1);
        assert_eq!(store.pins().get("summarize"), Some(hash.as_str()));
        assert_eq!(store.patterns_dir(), dir);
    }

    #[test]
    fn pattern_returns_none_for_unknown_name() {
        let dir = unique_dir("no-pattern");
        let store = FabricStore::load(&dir).expect("loads");
        cleanup(&dir);
        assert!(store.pattern("ghost").is_none());
    }

    #[test]
    fn gate_check_reports_unknown_pattern() {
        let dir = unique_dir("gate-unknown");
        let store = FabricStore::load(&dir).expect("loads");
        let err = store.gate_check("ghost", RunContext::Advisory).expect_err("must fail");
        cleanup(&dir);
        assert_eq!(err, FabricError::UnknownPattern("ghost".to_string()));
    }

    #[test]
    fn gate_check_passes_for_a_pinned_pattern() {
        let dir = unique_dir("gate-pinned");
        let body = "Summarize.";
        std::fs::write(dir.join(format!("summarize.{PATTERN_EXTENSION}")), body).expect("writes fixture");
        let hash = crate::hashutil::content_hash(body.as_bytes());
        std::fs::write(dir.join("pins.toml"), format!("[pins]\nsummarize = \"{hash}\"\n")).expect("writes pins");
        let store = FabricStore::load(&dir).expect("loads");
        let status = store.gate_check("summarize", RunContext::Gate).expect("must succeed");
        cleanup(&dir);
        assert!(status.is_pinned());
    }

    #[test]
    fn dry_run_reports_unknown_pattern() {
        let dir = unique_dir("dry-unknown");
        let store = FabricStore::load(&dir).expect("loads");
        let err = store.dry_run("ghost", RunContext::Advisory, b"input").expect_err("must fail");
        cleanup(&dir);
        assert_eq!(err, FabricError::UnknownPattern("ghost".to_string()));
    }

    #[test]
    fn dry_run_succeeds_for_a_loaded_unpinned_pattern_in_advisory_context() {
        let dir = unique_dir("dry-advisory");
        std::fs::write(dir.join(format!("summarize.{PATTERN_EXTENSION}")), "Summarize.").expect("writes fixture");
        let store = FabricStore::load(&dir).expect("loads");
        let plan = store.dry_run("summarize", RunContext::Advisory, b"input").expect("must succeed");
        cleanup(&dir);
        assert_eq!(plan.pattern, "summarize");
        assert!(!plan.pin_status.is_pinned());
    }

    #[test]
    fn run_reports_unknown_pattern() {
        let dir = unique_dir("run-unknown");
        let store = FabricStore::load(&dir).expect("loads");
        let model = RecordedModel::new("m");
        let mut chain = ReceiptChain::new(1_000_000).expect("valid interval");
        let err = store
            .run("ghost", RunContext::Advisory, b"input", &model, &mut chain, receipt_meta("r-1", "2026-07-07T00:00:00Z", "tester").expect("valid meta"))
            .expect_err("must fail");
        cleanup(&dir);
        assert_eq!(err, FabricError::UnknownPattern("ghost".to_string()));
        assert_eq!(chain.len(), 0);
    }

    #[test]
    fn run_succeeds_end_to_end_for_a_loaded_pinned_pattern() {
        let dir = unique_dir("run-e2e");
        let body = "Summarize the input.";
        std::fs::write(dir.join(format!("summarize.{PATTERN_EXTENSION}")), body).expect("writes fixture");
        let hash = crate::hashutil::content_hash(body.as_bytes());
        std::fs::write(dir.join("pins.toml"), format!("[pins]\nsummarize = \"{hash}\"\n")).expect("writes pins");

        let store = FabricStore::load(&dir).expect("loads");
        let model = RecordedModel::new("test-model").with_output("summarize", b"a summary".to_vec());
        let mut chain = ReceiptChain::new(1_000_000).expect("valid interval");
        let outcome = store
            .run(
                "summarize",
                RunContext::Gate,
                b"raw input",
                &model,
                &mut chain,
                receipt_meta("r-1", "2026-07-07T00:00:00Z", "tester").expect("valid meta"),
            )
            .expect("must succeed");
        cleanup(&dir);

        assert_eq!(outcome.output, b"a summary");
        assert_eq!(outcome.provenance.provenance, "pinned");
        assert_eq!(chain.len(), 1);
        assert!(chain.verify_full().is_ok());
    }

    #[test]
    fn receipt_meta_helper_builds_a_valid_meta() {
        let m = receipt_meta("r-9", "2026-07-07T00:00:00Z", "tester").expect("valid");
        assert_eq!(m.id.as_str(), "r-9");
        assert_eq!(m.actor, "tester");
    }

    #[test]
    fn receipt_meta_helper_rejects_invalid_id() {
        assert!(receipt_meta("", "2026-07-07T00:00:00Z", "tester").is_err());
    }

    #[test]
    fn two_stores_loaded_from_identical_content_are_equal() {
        let dir_a = unique_dir("eq-a");
        let dir_b = unique_dir("eq-b");
        std::fs::write(dir_a.join(format!("p.{PATTERN_EXTENSION}")), "body").expect("writes fixture");
        std::fs::write(dir_b.join(format!("p.{PATTERN_EXTENSION}")), "body").expect("writes fixture");
        let store_a = FabricStore::load(&dir_a).expect("loads");
        let store_b = FabricStore::load(&dir_b).expect("loads");
        cleanup(&dir_a);
        cleanup(&dir_b);
        assert_eq!(store_a.inventory(), store_b.inventory());
        assert_eq!(store_a.pins(), store_b.pins());
    }
}
