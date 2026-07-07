//! `T4.6`'s acceptance test — GATE-LL-4 hermetic criterion #6
//! (`P4_COMMS_PLANE_SCHEMATICS_LL20260707.md` §7): "receipt-coverage audit
//! rides `gate-map.toml`'s expected-receipts list (R-15/NA-5 — Warden
//! invariant #9)." Bound spine `validation_cmd`: `cargo test -p ll-comms
//! receipt_coverage` — every test function below is named with a
//! `receipt_coverage_` prefix so that filter reliably selects this file's
//! tests regardless of how `cargo test`'s substring matching resolves
//! across the crate's other integration-test binaries.
//!
//! Three acceptance properties, each proven directly against the crate's
//! public surface (never this test file's own re-implementation of the
//! reconciler):
//!
//! 1. **Seeded fail-open surface reddens** — an expected gate with no
//!    matching receipt turns [`ll_comms::receipt_coverage::CoverageReport::
//!    all_covered`] false, over the REAL vendored `gates/gate-map.toml`
//!    text (not a synthetic stand-in), proving the reconciler — not just
//!    the frozen `CoverageReport`/`CoverageVerdict` types — does the
//!    detecting.
//! 2. **Coverage receipt minted on green** — [`ll_comms::receipt_coverage::
//!    mint_coverage_receipt`] returns `Some` only once every vendored gate
//!    has a matching receipt, and `None` while any gap remains — "no green
//!    without receipt" cuts both ways.
//! 3. **Invariant #9 feed emits** — [`ll_comms::receipt_coverage::
//!    to_events`] produces one `lattice://receipt_coverage` [`EventRow`]
//!    per expected gate, which is exactly the typed seam Warden Glass
//!    (`ll-glass`, T4.4b) renders invariant #9 from (`ll_comms::
//!    receipt_coverage::verdict::{CoverageReport, CoverageVerdict}` proper,
//!    consumed there directly — this test proves the *producer* side).

use ll_comms::blackboard::schema::{EventRow, ReceiptRow};
use ll_comms::receipt_coverage::{
    is_covered_by, mint_coverage_receipt, parse_expected_receipts, reconcile, reconcile_fixture, to_events,
    CoverageVerdict, ExpectedGateReceipt, FixtureParseError, COVERAGE_AUDIT_ACTION, GATE_MAP_REQUIRED_RECEIPTS_FIXTURE,
    RECEIPT_COVERAGE_TOPIC, VENDORED_GATE_COUNT,
};
use ll_core::{PermissionClass, Verdict};

const TS: &str = "2026-07-07T00:00:00Z";

/// A synthetic gate-seal receipt row, action-shaped exactly like the two
/// real ones already sealed in this repo
/// (`gates/receipts/gate-ll-3/GATE-LL-3-0001-pass.json`,
/// `gates/receipts/gate-ll-reception/GATE-LL-RECEPTION-0001-pass.json`):
/// `"{gate_id}:{slug}"`.
fn seal_receipt(gate_id: &str) -> ReceiptRow {
    ReceiptRow {
        receipt_id: format!("receipt-{gate_id}"),
        action: format!("{gate_id}:hermetic-test-seal"),
        permission_class: PermissionClass::Read,
        verdict: "pass".to_string(),
        hash_self: None,
    }
}

/// Parses the real vendored fixture, propagating any parse error to the
/// caller — deliberately not `.expect()`-ing inside this helper (clippy's
/// `expect_used` lint only recognizes `#[test]`-attributed functions as
/// test code, not arbitrary helpers in an integration-test file, matching
/// this crate's own established `tests/envelopes.rs` convention).
fn all_expected_gates() -> Result<Vec<ExpectedGateReceipt>, FixtureParseError> {
    parse_expected_receipts(GATE_MAP_REQUIRED_RECEIPTS_FIXTURE)
}

// ---- the vendored fixture itself, read the way the reconciler will read it ------

#[test]
fn receipt_coverage_vendored_fixture_parses_to_the_pinned_gate_count() {
    let gates = all_expected_gates().expect("the vendored fixture must parse cleanly");
    assert_eq!(gates.len(), VENDORED_GATE_COUNT);
}

#[test]
fn receipt_coverage_vendored_fixture_contains_gate_ll_4_itself() {
    // The audit this test file exercises rides GATE-LL-4's own hermetic
    // criterion #6; the fixture it is parameterized over had better
    // actually list GATE-LL-4.
    let gates = all_expected_gates().expect("the vendored fixture must parse cleanly");
    assert!(gates.iter().any(|g| g.gate_id == "GATE-LL-4"));
}

// ---- property 1: seeded fail-open surface reddens, over real gate-map text -----

#[test]
fn receipt_coverage_seeded_fail_open_reddens_the_real_vendored_fixture() {
    let expected = all_expected_gates().expect("the vendored fixture must parse cleanly");
    // Seed every gate a receipt EXCEPT one — the GATE-LL-4 hermetic
    // criterion #6 fail-open shape itself: "an event WITHOUT a receipt
    // reddens the audit".
    let seeded_gap = "GATE-LL-OPS";
    let receipts: Vec<ReceiptRow> =
        expected.iter().filter(|g| g.gate_id != seeded_gap).map(|g| seal_receipt(&g.gate_id)).collect();

    let report = reconcile_fixture(GATE_MAP_REQUIRED_RECEIPTS_FIXTURE, &receipts).expect("fixture parses");
    assert!(!report.all_covered(), "a seeded missing receipt must reden the whole audit");
    assert_eq!(report.missing_events(), vec![seeded_gap]);
    assert_eq!(report.missing_count(), 1);
}

#[test]
fn receipt_coverage_zero_receipts_reddens_every_expected_gate() {
    let expected = all_expected_gates().expect("the vendored fixture must parse cleanly");
    let report = reconcile(&expected, &[]);
    assert!(!report.all_covered());
    assert_eq!(report.missing_count(), expected.len());
}

#[test]
fn receipt_coverage_full_coverage_is_reachable_and_all_covered_when_every_gate_has_a_receipt() {
    let expected = all_expected_gates().expect("the vendored fixture must parse cleanly");
    let receipts: Vec<ReceiptRow> = expected.iter().map(|g| seal_receipt(&g.gate_id)).collect();
    let report = reconcile(&expected, &receipts);
    assert!(report.all_covered());
    assert_eq!(report.missing_count(), 0);
}

#[test]
fn receipt_coverage_an_unrelated_receipt_never_falsely_covers_a_gate() {
    // A receipt minted for a *different* gate must never be mistaken for
    // GATE-LL-9's coverage (GATE-LL-9 has the corpus's only multi-line,
    // two-entry required_receipts array — the sharpest real case for a
    // careless implementation to conflate).
    let target = ExpectedGateReceipt {
        gate_id: "GATE-LL-9".to_string(),
        required_receipts: vec!["x".to_string()],
    };
    let receipts = vec![seal_receipt("GATE-LL-8"), seal_receipt("GATE-LL-SEAL")];
    assert!(!is_covered_by(&target, &receipts));
}

// ---- property 2: coverage receipt minted on green, withheld on red -------------

#[test]
fn receipt_coverage_receipt_is_withheld_while_the_fixture_is_red() {
    let expected = all_expected_gates().expect("the vendored fixture must parse cleanly");
    let receipts: Vec<ReceiptRow> =
        expected.iter().filter(|g| g.gate_id != "GATE-LL-0").map(|g| seal_receipt(&g.gate_id)).collect();
    let report = reconcile(&expected, &receipts);
    let minted = mint_coverage_receipt(&report, "cov-gate-ll-4-0001", TS, "test-harness")
        .expect("mint_coverage_receipt must not error on valid inputs");
    assert!(minted.is_none(), "no coverage receipt may be minted while any expected gate is missing its receipt");
}

#[test]
fn receipt_coverage_receipt_is_minted_once_every_vendored_gate_is_covered() {
    let expected = all_expected_gates().expect("the vendored fixture must parse cleanly");
    let receipts: Vec<ReceiptRow> = expected.iter().map(|g| seal_receipt(&g.gate_id)).collect();
    let report = reconcile(&expected, &receipts);
    let minted = mint_coverage_receipt(&report, "cov-gate-ll-4-0002", TS, "test-harness")
        .expect("mint_coverage_receipt must not error on valid inputs")
        .expect("a fully green report must mint a coverage-audit receipt");
    assert_eq!(minted.action, COVERAGE_AUDIT_ACTION);
    assert_eq!(minted.permission_class, PermissionClass::Read);
    assert_eq!(minted.verdict, Verdict::Pass);
}

#[test]
fn receipt_coverage_minted_receipt_evidence_matches_the_real_gate_count() {
    let expected = all_expected_gates().expect("the vendored fixture must parse cleanly");
    let receipts: Vec<ReceiptRow> = expected.iter().map(|g| seal_receipt(&g.gate_id)).collect();
    let report = reconcile(&expected, &receipts);
    let minted = mint_coverage_receipt(&report, "cov-gate-ll-4-0003", TS, "test-harness")
        .expect("no validation error")
        .expect("green report mints");
    assert_eq!(minted.evidence[0].value, VENDORED_GATE_COUNT.to_string());
}

// ---- property 3: invariant #9 feed emits ---------------------------------------

#[test]
fn receipt_coverage_to_events_feeds_one_row_per_gate_on_the_receipt_coverage_topic() {
    let expected = all_expected_gates().expect("the vendored fixture must parse cleanly");
    let receipts: Vec<ReceiptRow> = expected.iter().map(|g| seal_receipt(&g.gate_id)).collect();
    let report = reconcile(&expected, &receipts);
    let events: Vec<EventRow> = to_events(&report, TS, "gate-ll-4-coverage");
    assert_eq!(events.len(), VENDORED_GATE_COUNT);
    for event in &events {
        assert_eq!(event.topic, RECEIPT_COVERAGE_TOPIC);
    }
}

#[test]
fn receipt_coverage_to_events_surfaces_which_gate_is_missing_in_its_payload() {
    let expected = all_expected_gates().expect("the vendored fixture must parse cleanly");
    let receipts: Vec<ReceiptRow> =
        expected.iter().filter(|g| g.gate_id != "GATE-LL-NAV").map(|g| seal_receipt(&g.gate_id)).collect();
    let report = reconcile(&expected, &receipts);
    let events = to_events(&report, TS, "gate-ll-4-coverage");
    let missing_event = events
        .iter()
        .find(|e| e.payload_summary.contains("GATE-LL-NAV"))
        .expect("a missing-gate event row must exist for GATE-LL-NAV");
    assert!(missing_event.payload_summary.contains("missing expected receipt"));
}

#[test]
fn receipt_coverage_to_events_is_the_typed_seam_warden_glass_renders_invariant_9_from() {
    // This is the boundary D4 froze: Warden Glass reads CoverageReport /
    // CoverageVerdict directly (never this reconciler's internals). Prove
    // the shape it needs is exactly what reconcile() + to_events() emit
    // together — a CoverageReport whose verdicts distinguish Covered from
    // Missing, and an events feed derived from the same report.
    let expected = all_expected_gates().expect("the vendored fixture must parse cleanly");
    let receipts: Vec<ReceiptRow> =
        expected.iter().filter(|g| g.gate_id != "GATE-LL-6").map(|g| seal_receipt(&g.gate_id)).collect();
    let report = reconcile(&expected, &receipts);

    let missing_verdicts: Vec<&CoverageVerdict> = report.verdicts.iter().filter(|v| !v.is_covered()).collect();
    assert_eq!(missing_verdicts.len(), 1);
    assert_eq!(missing_verdicts[0].event(), "GATE-LL-6");

    let events = to_events(&report, TS, "gate-ll-4-coverage");
    assert_eq!(events.len(), report.verdicts.len());
}

// ---- fixture-parsing error path, at the integration boundary -------------------

#[test]
fn receipt_coverage_a_malformed_gate_map_fixture_is_rejected_not_silently_accepted() {
    let malformed = "[[gates]]\nrequired_receipts = [\"x\"]\n"; // no id
    let result = parse_expected_receipts(malformed);
    assert!(matches!(result, Err(FixtureParseError::MissingId { .. })));
}

#[test]
fn receipt_coverage_reconcile_fixture_propagates_the_same_parse_error() {
    let malformed = "[[gates]]\nrequired_receipts = [\"x\"]\n";
    let result = reconcile_fixture(malformed, &[]);
    assert!(result.is_err());
}

// ---- live-lane drift tripwire (P4 MEDIUM remediation) ---------------------------
//
// `GATE_MAP_REQUIRED_RECEIPTS_FIXTURE` (`expected.rs`) is a hermetic, hand-vendored
// SNAPSHOT of `../loom-lattice/gates/gate-map.toml` -- by design it is never
// re-read from that out-of-repo path at hermetic-test time (this crate's own
// `cargo test --workspace` must stay filesystem-hermetic; see `expected.rs`'s
// module docs). Left alone, that means a live `gate-map.toml` edit can drift from
// this vendored copy while every hermetic test above keeps reporting green --
// coverage would then be auditing a stale expectation, not the real gate list.
//
// This is the named, covered seam for that gap: an `#[ignore]`d test, run ONLY by
// `scripts/gate-stack-live.sh`'s live lane (never by the hermetic
// `cargo test --workspace` gate, never by a bare `cargo test -p ll-comms`), which
// re-parses the live file with the exact same `parse_expected_receipts` grammar
// the vendored fixture uses and diffs the two gate inventories. Absence of the
// live file (off-habitat, path moved) is reported HONEST-DEGRADED and the test
// still passes -- an unreachable file is not evidence of drift. A real mismatch
// (a dropped/added/renamed gate, or a changed `required_receipts` string) fails
// this test, and therefore reddens the live-lane script that invoked it.
#[test]
#[ignore = "live-lane only (non-hermetic): reads the out-of-repo loom-lattice/gates/gate-map.toml; \
            run via `scripts/gate-stack-live.sh`, never `cargo test --workspace` or a bare `cargo test`"]
fn live_gate_map_toml_has_not_drifted_from_the_vendored_fixture() {
    // Resolved relative to this crate's manifest dir (`CARGO_MANIFEST_DIR`,
    // `.../loom-lattice-habitat/crates/ll-comms`), NOT the process cwd --
    // `cargo test`'s integration-test binaries run with cwd already pinned to
    // the crate root, so a plain `"../loom-lattice/..."` relative path would
    // silently resolve to the wrong, nonexistent `crates/loom-lattice/...`.
    // Three levels up from the crate manifest dir is the workspace root
    // (`.../claude-code-workspace`), matching `scripts/gate-stack-live.sh`'s
    // own `../loom-lattice/gates/gate-map.toml` reference (which IS relative
    // to that script's repo-root cwd).
    let live_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../loom-lattice/gates/gate-map.toml");
    let Ok(live_text) = std::fs::read_to_string(&live_path) else {
        println!(
            "HONEST-DEGRADED: live gate-map.toml not found at {} (off-habitat, or the design-corpus \
             path moved) -- drift check skipped, not silently passed as a real comparison",
            live_path.display()
        );
        return;
    };

    let vendored = all_expected_gates().expect("the vendored fixture must parse cleanly");
    let live = parse_expected_receipts(&live_text)
        .expect("the live gate-map.toml must parse under the exact same grammar the vendored fixture uses");

    let vendored_ids: Vec<&str> = vendored.iter().map(|g| g.gate_id.as_str()).collect();
    let live_ids: Vec<&str> = live.iter().map(|g| g.gate_id.as_str()).collect();
    assert_eq!(
        vendored_ids, live_ids,
        "GATE_MAP_REQUIRED_RECEIPTS_FIXTURE's gate inventory has drifted from the live gate-map.toml \
         -- re-vendor crates/ll-comms/src/receipt_coverage/expected.rs per its own module docs"
    );

    for live_gate in &live {
        let vendored_gate = vendored.iter().find(|g| g.gate_id == live_gate.gate_id).unwrap_or_else(|| {
            panic!("gate '{}' is present in the live gate-map.toml but not in the vendored fixture", live_gate.gate_id)
        });
        assert_eq!(
            vendored_gate.required_receipts, live_gate.required_receipts,
            "gate '{}''s required_receipts text has drifted between the vendored fixture and the live \
             gate-map.toml -- re-vendor expected.rs",
            live_gate.gate_id
        );
    }

    println!("LIVE: vendored receipt-coverage fixture matches the live gate-map.toml (0 drift, {} gates)", live.len());
}
