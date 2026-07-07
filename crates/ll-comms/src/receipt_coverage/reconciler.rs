//! T4.6's receipt-coverage reconciler (R-15/NA-5, GATE-LL-4 hermetic
//! criterion #6).
//!
//! # T4.6 write lease
//!
//! This file (plus this crate's own `tests/receipt_coverage.rs`) is
//! entirely T4.6's to fill. Diff [`super::expected`]'s expected-receipt list
//! (parameterized over `gates/gate-map.toml`'s `required_receipts`, per a
//! vendored fixture copy — the schema-vendoring precedent already used
//! elsewhere in this corpus) against `crate::blackboard::schema::
//! {ReceiptRow, EventRow}`, producing a [`super::verdict::CoverageReport`].
//! Acceptance: a seeded fail-open fixture (an event with no matching
//! receipt) must turn the report RED (`CoverageReport::all_covered() ==
//! false`) — this crate's own `verdict.rs` unit test already proves the
//! *report* type reddens correctly on such input; T4.6's job is proving the
//! *reconciler* actually produces that input from a real gate-map + chain
//! pairing, hermetically.
//!
//! # Design: `ReceiptRow` is the coverage source of truth, `EventRow` feeds
//! the audit's own topic
//!
//! [`reconcile`] answers "is gate X covered?" purely from
//! [`crate::blackboard::schema::ReceiptRow`] (the `receipts` hash-chain
//! table): a gate is [`CoverageVerdict::Covered`] iff some receipt's
//! `action` starts with [`super::expected::ExpectedGateReceipt::
//! expected_action_prefix`] — mirroring the two real gate-seal receipts
//! already minted in this repo (`gates/receipts/gate-ll-3/
//! GATE-LL-3-0001-pass.json`, `gates/receipts/gate-ll-reception/
//! GATE-LL-RECEPTION-0001-pass.json`).
//!
//! [`crate::blackboard::schema::EventRow`] is used the other direction:
//! [`to_events`] turns a finished [`CoverageReport`] into the append-only
//! `events` rows the audit would publish to feed Glass-topic subscriptions
//! (`EventRow`'s own doc: "Append-only event log feeding subscriptions +
//! Glass topics") — `lattice://receipt_coverage`, one row per verdict. This
//! keeps the reconciler's two blackboard reads honest and distinct:
//! `receipts` is *consulted* to decide coverage, `events` is *produced* to
//! announce the audit's own outcome.

use ll_core::{CoreError, Evidence, LatticeReceipt, PermissionClass, ReceiptId, Verdict};

use super::expected::{parse_expected_receipts, ExpectedGateReceipt, FixtureParseError};
use super::verdict::{CoverageReport, CoverageVerdict};
use crate::blackboard::schema::{EventRow, ReceiptRow};

/// The blackboard event topic the coverage-audit publishes to
/// (`P4_COMMS_PLANE_SCHEMATICS_LL20260707.md` §7's Warden-Glass feed).
pub const RECEIPT_COVERAGE_TOPIC: &str = "lattice://receipt_coverage";

/// The `action` every coverage-audit's own minted receipt carries
/// ([`mint_coverage_receipt`]) — the audit's outcome is itself receipted
/// under `GATE-LL-4` (the gate this audit's hermetic criterion belongs to,
/// `gates/gate-map.toml`'s `GATE-LL-4` row, criterion #6).
pub const COVERAGE_AUDIT_ACTION: &str = "GATE-LL-4:receipt-coverage-audit";

/// Returns `true` if some row in `receipts` carries an `action` starting
/// with `expected`'s [`ExpectedGateReceipt::expected_action_prefix`] — the
/// single fact [`reconcile`] turns into a [`CoverageVerdict`] per gate.
#[must_use]
pub fn is_covered_by(expected: &ExpectedGateReceipt, receipts: &[ReceiptRow]) -> bool {
    let prefix = expected.expected_action_prefix();
    receipts.iter().any(|receipt| receipt.action.starts_with(prefix.as_str()))
}

/// Reconciles `expected` (one row per `gates/gate-map.toml` `[[gates]]`
/// table — see [`super::expected::parse_expected_receipts`]) against
/// `receipts` (the blackboard's `receipts` table), producing one
/// [`CoverageVerdict`] per expected gate, in `expected`'s declaration
/// order.
#[must_use]
pub fn reconcile(expected: &[ExpectedGateReceipt], receipts: &[ReceiptRow]) -> CoverageReport {
    let verdicts = expected
        .iter()
        .map(|gate| {
            if is_covered_by(gate, receipts) {
                CoverageVerdict::Covered {
                    event: gate.gate_id.clone(),
                }
            } else {
                CoverageVerdict::Missing {
                    event: gate.gate_id.clone(),
                    expected_action: gate.expected_action_prefix(),
                }
            }
        })
        .collect();
    CoverageReport::new(verdicts)
}

/// Parses `fixture_text` (shaped like [`super::expected::
/// GATE_MAP_REQUIRED_RECEIPTS_FIXTURE`]) then reconciles it against
/// `receipts` in one step — the "real gate-map + chain pairing, hermetic"
/// path `tests/receipt_coverage.rs`'s acceptance tests exercise.
///
/// # Errors
///
/// Returns [`FixtureParseError`] if `fixture_text` fails to parse (see
/// [`super::expected::parse_expected_receipts`]).
pub fn reconcile_fixture(fixture_text: &str, receipts: &[ReceiptRow]) -> Result<CoverageReport, FixtureParseError> {
    let expected = parse_expected_receipts(fixture_text)?;
    Ok(reconcile(&expected, receipts))
}

/// Builds one [`EventRow`] per verdict in `report`, in report order — what
/// the reconciler would append to the blackboard's append-only `events`
/// table to feed Glass-topic subscriptions. `ts` is the caller-supplied RFC
/// 3339 timestamp (this function performs no clock reads of its own —
/// deterministic and hermetically testable); `id_prefix` seeds each row's
/// `event_id` as `"{id_prefix}-{index}"` (`index` 0-based, report order).
#[must_use]
pub fn to_events(report: &CoverageReport, ts: &str, id_prefix: &str) -> Vec<EventRow> {
    report
        .verdicts
        .iter()
        .enumerate()
        .map(|(index, verdict)| {
            let payload_summary = match verdict {
                CoverageVerdict::Covered { event } => format!("{event}: receipt-coverage satisfied"),
                CoverageVerdict::Missing { event, expected_action } => {
                    format!("{event}: missing expected receipt (action prefix '{expected_action}')")
                }
            };
            EventRow {
                event_id: format!("{id_prefix}-{index}"),
                topic: RECEIPT_COVERAGE_TOPIC.to_string(),
                ts: ts.to_string(),
                payload_summary,
            }
        })
        .collect()
}

/// Builds the coverage-audit's own candidate [`LatticeReceipt`] — minted
/// ONLY when `report.all_covered()` (green). "No green without receipt"
/// cuts both ways here: the audit never attests a coverage pass it did not
/// observe, so a still-red report yields `Ok(None)` rather than a receipt
/// falsely claiming full coverage
/// (`P4_COMMS_PLANE_SCHEMATICS_LL20260707.md` §7). The returned receipt is
/// unsealed (`hash_prev`/`hash_self` unset) — sealing it into the actual
/// hash-chain is the caller's job via
/// `crate::blackboard::store::BlackboardStore::append_receipt`, which this
/// module does not call directly (T4.1 owns `store.rs`).
///
/// # Errors
///
/// Returns the underlying [`CoreError`] if `receipt_id` fails
/// [`ReceiptId::new`]'s identifier-charset validation, or if `ts`/`actor`
/// fail [`LatticeReceipt::new`]'s validation (e.g. a malformed RFC 3339
/// timestamp, or an empty actor string).
pub fn mint_coverage_receipt(
    report: &CoverageReport,
    receipt_id: &str,
    ts: &str,
    actor: &str,
) -> Result<Option<LatticeReceipt>, CoreError> {
    if !report.all_covered() {
        return Ok(None);
    }
    let id = ReceiptId::new(receipt_id)?;
    let evidence = vec![Evidence::new("receipt_coverage_verdict_count", report.verdicts.len().to_string())];
    let receipt = LatticeReceipt::new(
        id,
        ts,
        actor,
        COVERAGE_AUDIT_ACTION,
        PermissionClass::Read,
        Verdict::Pass,
        evidence,
    )?;
    Ok(Some(receipt))
}

#[cfg(test)]
mod tests {
    use ll_core::PermissionClass;

    use super::{is_covered_by, mint_coverage_receipt, reconcile, reconcile_fixture, to_events, COVERAGE_AUDIT_ACTION, RECEIPT_COVERAGE_TOPIC};
    use crate::blackboard::schema::ReceiptRow;
    use crate::receipt_coverage::expected::{parse_expected_receipts, ExpectedGateReceipt, GATE_MAP_REQUIRED_RECEIPTS_FIXTURE};
    use crate::receipt_coverage::verdict::CoverageVerdict;

    const TS: &str = "2026-07-07T00:00:00Z";

    fn gate(id: &str) -> ExpectedGateReceipt {
        ExpectedGateReceipt {
            gate_id: id.to_string(),
            required_receipts: vec![format!("{id} gate receipt")],
        }
    }

    fn receipt(action: &str) -> ReceiptRow {
        ReceiptRow {
            receipt_id: format!("r-{action}"),
            action: action.to_string(),
            permission_class: PermissionClass::Read,
            verdict: "pass".to_string(),
            hash_self: None,
        }
    }

    // ---- is_covered_by ------------------------------------------------------------

    #[test]
    fn is_covered_by_true_when_a_receipt_action_starts_with_the_gate_prefix() {
        let g = gate("GATE-LL-4");
        let receipts = vec![receipt("GATE-LL-4:some-seal")];
        assert!(is_covered_by(&g, &receipts));
    }

    #[test]
    fn is_covered_by_false_when_no_receipt_matches() {
        let g = gate("GATE-LL-4");
        let receipts = vec![receipt("GATE-LL-1:some-seal")];
        assert!(!is_covered_by(&g, &receipts));
    }

    #[test]
    fn is_covered_by_false_on_empty_receipts() {
        let g = gate("GATE-LL-4");
        assert!(!is_covered_by(&g, &[]));
    }

    #[test]
    fn is_covered_by_does_not_confuse_gate_ll_1_with_gate_ll_10() {
        let g = gate("GATE-LL-1");
        let receipts = vec![receipt("GATE-LL-10:seal")];
        assert!(!is_covered_by(&g, &receipts), "GATE-LL-1's prefix must not match GATE-LL-10's receipt");
    }

    #[test]
    fn is_covered_by_matches_regardless_of_the_receipts_position_in_the_slice() {
        let g = gate("GATE-LL-3");
        let receipts = vec![
            receipt("GATE-LL-1:seal"),
            receipt("GATE-LL-2:seal"),
            receipt("GATE-LL-3:seal"),
            receipt("GATE-LL-9:seal"),
        ];
        assert!(is_covered_by(&g, &receipts));
    }

    // ---- reconcile ------------------------------------------------------------------

    #[test]
    fn reconcile_marks_every_gate_covered_when_every_receipt_present() {
        let expected = vec![gate("GATE-LL-0"), gate("GATE-LL-1")];
        let receipts = vec![receipt("GATE-LL-0:seal"), receipt("GATE-LL-1:seal")];
        let report = reconcile(&expected, &receipts);
        assert!(report.all_covered());
        assert_eq!(report.missing_count(), 0);
    }

    #[test]
    fn reconcile_reddens_when_one_gate_has_no_receipt() {
        let expected = vec![gate("GATE-LL-0"), gate("GATE-LL-1"), gate("GATE-LL-2")];
        let receipts = vec![receipt("GATE-LL-0:seal"), receipt("GATE-LL-2:seal")];
        let report = reconcile(&expected, &receipts);
        assert!(!report.all_covered());
        assert_eq!(report.missing_events(), vec!["GATE-LL-1"]);
    }

    #[test]
    fn reconcile_on_empty_expected_is_trivially_all_covered() {
        let report = reconcile(&[], &[receipt("GATE-LL-0:seal")]);
        assert!(report.all_covered());
        assert_eq!(report.verdicts.len(), 0);
    }

    #[test]
    fn reconcile_on_empty_receipts_marks_every_expected_gate_missing() {
        let expected = vec![gate("GATE-LL-0"), gate("GATE-LL-1")];
        let report = reconcile(&expected, &[]);
        assert_eq!(report.missing_count(), 2);
    }

    #[test]
    fn reconcile_preserves_expected_declaration_order_in_the_report() {
        let expected = vec![gate("GATE-LL-9"), gate("GATE-LL-0"), gate("GATE-LL-4")];
        let receipts = vec![receipt("GATE-LL-9:seal"), receipt("GATE-LL-0:seal"), receipt("GATE-LL-4:seal")];
        let report = reconcile(&expected, &receipts);
        let order: Vec<&str> = report.verdicts.iter().map(CoverageVerdict::event).collect();
        assert_eq!(order, vec!["GATE-LL-9", "GATE-LL-0", "GATE-LL-4"]);
    }

    #[test]
    fn reconcile_missing_verdicts_carry_the_gate_prefix_as_expected_action() {
        let expected = vec![gate("GATE-LL-7")];
        let report = reconcile(&expected, &[]);
        match &report.verdicts[0] {
            CoverageVerdict::Missing { expected_action, .. } => assert_eq!(expected_action, "GATE-LL-7:"),
            CoverageVerdict::Covered { .. } => panic!("expected a Missing verdict"),
        }
    }

    // ---- reconcile_fixture: the real gate-map + chain pairing, hermetically -------

    #[test]
    fn reconcile_fixture_propagates_a_fixture_parse_error() {
        let malformed = "[[gates]]\nrequired_receipts = [\"x\"]\n";
        assert!(reconcile_fixture(malformed, &[]).is_err());
    }

    #[test]
    fn reconcile_fixture_over_the_real_vendored_fixture_with_zero_receipts_is_fully_red() {
        let report = reconcile_fixture(GATE_MAP_REQUIRED_RECEIPTS_FIXTURE, &[]).expect("fixture parses");
        assert!(!report.all_covered());
        let expected_count = parse_expected_receipts(GATE_MAP_REQUIRED_RECEIPTS_FIXTURE).expect("parses").len();
        assert_eq!(report.missing_count(), expected_count);
    }

    #[test]
    fn reconcile_fixture_over_the_real_vendored_fixture_is_fully_green_when_every_gate_has_a_receipt() {
        let expected = parse_expected_receipts(GATE_MAP_REQUIRED_RECEIPTS_FIXTURE).expect("parses");
        let receipts: Vec<ReceiptRow> = expected
            .iter()
            .map(|gate| receipt(&format!("{}:synthetic-seal", gate.gate_id)))
            .collect();
        let report = reconcile_fixture(GATE_MAP_REQUIRED_RECEIPTS_FIXTURE, &receipts).expect("fixture parses");
        assert!(report.all_covered(), "every vendored gate has a matching receipt; report must be green");
    }

    #[test]
    fn reconcile_fixture_seeded_fail_open_reddens_on_exactly_the_one_gate_missing_a_receipt() {
        // The R-15/NA-5 acceptance property, over real gate-map text: build
        // a receipt for every vendored gate EXCEPT one, and confirm the
        // report reddens on precisely that one gate — proving the
        // reconciler (not just CoverageReport's own type-level logic)
        // detects the fail-open.
        let expected = parse_expected_receipts(GATE_MAP_REQUIRED_RECEIPTS_FIXTURE).expect("parses");
        let seeded_gap = "GATE-LL-9";
        let receipts: Vec<ReceiptRow> = expected
            .iter()
            .filter(|gate| gate.gate_id != seeded_gap)
            .map(|gate| receipt(&format!("{}:synthetic-seal", gate.gate_id)))
            .collect();
        let report = reconcile_fixture(GATE_MAP_REQUIRED_RECEIPTS_FIXTURE, &receipts).expect("fixture parses");
        assert!(!report.all_covered());
        assert_eq!(report.missing_events(), vec![seeded_gap]);
    }

    // ---- to_events ------------------------------------------------------------------

    #[test]
    fn to_events_builds_one_row_per_verdict_on_the_receipt_coverage_topic() {
        let expected = vec![gate("GATE-LL-0"), gate("GATE-LL-1")];
        let receipts = vec![receipt("GATE-LL-0:seal")];
        let report = reconcile(&expected, &receipts);
        let events = to_events(&report, TS, "cov");
        assert_eq!(events.len(), 2);
        for event in &events {
            assert_eq!(event.topic, RECEIPT_COVERAGE_TOPIC);
            assert_eq!(event.ts, TS);
        }
    }

    #[test]
    fn to_events_ids_are_sequential_and_prefixed() {
        let expected = vec![gate("GATE-LL-0"), gate("GATE-LL-1"), gate("GATE-LL-2")];
        let report = reconcile(&expected, &[]);
        let events = to_events(&report, TS, "cov");
        let ids: Vec<&str> = events.iter().map(|e| e.event_id.as_str()).collect();
        assert_eq!(ids, vec!["cov-0", "cov-1", "cov-2"]);
    }

    #[test]
    fn to_events_covered_payload_differs_from_missing_payload() {
        let expected = vec![gate("GATE-LL-0"), gate("GATE-LL-1")];
        let receipts = vec![receipt("GATE-LL-0:seal")];
        let report = reconcile(&expected, &receipts);
        let events = to_events(&report, TS, "cov");
        assert!(events[0].payload_summary.contains("satisfied"));
        assert!(events[1].payload_summary.contains("missing expected receipt"));
        assert!(events[1].payload_summary.contains("GATE-LL-1:"));
    }

    #[test]
    fn to_events_on_an_empty_report_yields_no_rows() {
        assert!(to_events(&reconcile(&[], &[]), TS, "cov").is_empty());
    }

    // ---- mint_coverage_receipt --------------------------------------------------

    #[test]
    fn mint_coverage_receipt_returns_none_when_the_report_is_red() {
        let expected = vec![gate("GATE-LL-0")];
        let report = reconcile(&expected, &[]);
        let minted = mint_coverage_receipt(&report, "cov-0001", TS, "reconciler-test").expect("no validation error");
        assert!(minted.is_none(), "a red report must never mint a coverage-pass receipt");
    }

    #[test]
    fn mint_coverage_receipt_returns_some_when_the_report_is_green() {
        let expected = vec![gate("GATE-LL-0")];
        let receipts = vec![receipt("GATE-LL-0:seal")];
        let report = reconcile(&expected, &receipts);
        let minted = mint_coverage_receipt(&report, "cov-0001", TS, "reconciler-test")
            .expect("no validation error")
            .expect("green report mints a receipt");
        assert_eq!(minted.action, COVERAGE_AUDIT_ACTION);
        assert_eq!(minted.permission_class, PermissionClass::Read);
        assert_eq!(minted.verdict, ll_core::Verdict::Pass);
        assert!(minted.hash_self.is_none(), "candidate receipt is unsealed until appended to a real chain");
    }

    #[test]
    fn mint_coverage_receipt_on_an_empty_expected_list_is_trivially_green_and_mints() {
        let report = reconcile(&[], &[]);
        let minted = mint_coverage_receipt(&report, "cov-0001", TS, "reconciler-test").expect("no validation error");
        assert!(minted.is_some());
    }

    #[test]
    fn mint_coverage_receipt_rejects_a_malformed_timestamp() {
        let expected = vec![gate("GATE-LL-0")];
        let receipts = vec![receipt("GATE-LL-0:seal")];
        let report = reconcile(&expected, &receipts);
        let result = mint_coverage_receipt(&report, "cov-0001", "not-a-timestamp", "reconciler-test");
        assert!(result.is_err());
    }

    #[test]
    fn mint_coverage_receipt_rejects_an_invalid_receipt_id() {
        let expected = vec![gate("GATE-LL-0")];
        let receipts = vec![receipt("GATE-LL-0:seal")];
        let report = reconcile(&expected, &receipts);
        let result = mint_coverage_receipt(&report, "", TS, "reconciler-test");
        assert!(result.is_err());
    }

    #[test]
    fn mint_coverage_receipt_rejects_an_empty_actor() {
        let expected = vec![gate("GATE-LL-0")];
        let receipts = vec![receipt("GATE-LL-0:seal")];
        let report = reconcile(&expected, &receipts);
        let result = mint_coverage_receipt(&report, "cov-0001", TS, "");
        assert!(result.is_err());
    }

    #[test]
    fn mint_coverage_receipt_evidence_records_the_verdict_count() {
        let expected = vec![gate("GATE-LL-0"), gate("GATE-LL-1")];
        let receipts = vec![receipt("GATE-LL-0:seal"), receipt("GATE-LL-1:seal")];
        let report = reconcile(&expected, &receipts);
        let minted = mint_coverage_receipt(&report, "cov-0002", TS, "reconciler-test")
            .expect("no validation error")
            .expect("green mints");
        assert_eq!(minted.evidence.len(), 1);
        assert_eq!(minted.evidence[0].value, "2");
    }
}
