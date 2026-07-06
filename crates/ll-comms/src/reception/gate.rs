//! The GATE-LL-RECEPTION hermetic-lane receipt path (T3.6).
//!
//! [`mint_reception_receipt`] mints the primary GATE-LL-RECEPTION
//! hermetic-lane receipt, carrying [`InteractionLedger`] rows as evidence
//! (hermetic criterion b). [`mint_reception_breadth_receipt`] mints the
//! companion reception-breadth receipt for the north metric's second axis.
//! Both append to a caller-supplied [`ReceiptChain`] and return the sealed
//! [`LatticeReceipt`] (hash-chained, chain-valid).
//!
//! ## CRITICAL BOUNDARY
//!
//! This module never edits `gate-map.toml`'s `[mvp]` section and never
//! claims MVP status anywhere — the GATE-LL-RECEPTION gate's MVP-blocking
//! status is TBC-at-T0.0 and stays TBC. Neither minted receipt's action,
//! evidence kind, or evidence value ever contains an MVP claim — see the
//! `*_never_contains_mvp_claim*` tests below, which operationally enforce
//! this boundary rather than merely asserting it in prose.

use ll_core::{CoreError, Evidence, LatticeReceipt, PermissionClass, ReceiptChain, ReceiptId, Verdict};
use thiserror::Error;

use super::breadth::ReceptionBreadth;
use super::interaction_ledger::InteractionLedger;

/// The `lattice.receipt.v1` `action` value [`mint_reception_receipt`] mints.
pub const GATE_LL_RECEPTION_ACTION: &str = "gate.ll_reception";

/// The `lattice.receipt.v1` `action` value [`mint_reception_breadth_receipt`]
/// mints.
pub const RECEPTION_BREADTH_ACTION: &str = "reception.breadth";

/// Errors minting a GATE-LL-RECEPTION receipt.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum GateError {
    /// Building the [`ReceiptId`]/[`LatticeReceipt`], or appending it to the
    /// [`ReceiptChain`], failed.
    #[error("GATE-LL-RECEPTION receipt mint/append failed: {0}")]
    Receipt(CoreError),
    /// A ledger `target` contains a control character (e.g. a newline).
    /// Refused outright rather than escaped: this receipt's evidence keys
    /// splice `target` verbatim into `Evidence.kind` as
    /// `target:{target}:...`, and a control character there could forge a
    /// multi-line or duplicate-looking evidence key -- fail-closed per this
    /// habitat's evidence law.
    #[error(
        "reception target `{}` contains a control character (code point U+{:04X}); \
         refusing to mint a receipt with a forgeable evidence key",
        .target.escape_debug(),
        *offending_char as u32
    )]
    TargetContainsControlChar {
        /// The offending target string, verbatim.
        target: String,
        /// The specific control character found.
        offending_char: char,
    },
}

/// Returns the first ASCII/Unicode control character (`char::is_control`)
/// in `s`, if any -- the character class (including `\n`/`\r`/`\0`) that
/// could forge a multi-line or duplicate-looking evidence key if spliced
/// verbatim into `Evidence.kind`.
fn first_control_char(s: &str) -> Option<char> {
    s.chars().find(|c| c.is_control())
}

/// Mints the primary GATE-LL-RECEPTION hermetic-lane receipt into `chain`,
/// carrying every [`InteractionLedger`] row as evidence (`target`, `dwell`,
/// `ignore_rate`, `act_rate`, `saturation`) plus the count of act-rate~0
/// auto-flagged targets. The receipt's [`Verdict`] is [`Verdict::Pass`] if
/// no target is flagged, or [`Verdict::Partial`] if at least one is — a
/// flagged target is a signal for re-rationalisation, not a hard gate
/// failure, but it must never render silently green.
///
/// # Errors
///
/// Returns [`GateError::TargetContainsControlChar`] if any ledger `target`
/// contains a control character (checked BEFORE any evidence is built, so a
/// refusal never partially mints), or [`GateError::Receipt`] if minting the
/// [`ReceiptId`]/[`LatticeReceipt`], or appending it to `chain`, fails.
pub fn mint_reception_receipt(
    chain: &mut ReceiptChain,
    ledger: &InteractionLedger,
    actor: impl Into<String>,
    ts: impl Into<String>,
) -> Result<LatticeReceipt, GateError> {
    let rows = ledger.rows();
    let flagged = ledger.flagged_targets();

    for named_row in &rows {
        if let Some(offending_char) = first_control_char(&named_row.target) {
            return Err(GateError::TargetContainsControlChar {
                target: named_row.target.clone(),
                offending_char,
            });
        }
    }

    let mut evidence = vec![
        Evidence::new("ledger_target_count", rows.len().to_string()),
        Evidence::new("flagged_target_count", flagged.len().to_string()),
    ];
    for named_row in &rows {
        let target = &named_row.target;
        evidence.push(Evidence::new(format!("target:{target}:dwell_ms"), named_row.row.dwell_ms.to_string()));
        evidence.push(Evidence::new(
            format!("target:{target}:ignore_rate"),
            format!("{:.6}", ledger.ignore_rate(target)),
        ));
        evidence.push(Evidence::new(
            format!("target:{target}:act_rate"),
            format!("{:.6}", ledger.act_rate(target)),
        ));
        evidence.push(Evidence::new(
            format!("target:{target}:saturation"),
            format!("{:.6}", ledger.saturation(target)),
        ));
        evidence.push(Evidence::new(
            format!("target:{target}:act_rate_alarm"),
            ledger.act_rate_alarm(target).to_string(),
        ));
    }

    let verdict = if flagged.is_empty() { Verdict::Pass } else { Verdict::Partial };
    let receipt_id = ReceiptId::new(format!("gate-ll-reception-{:04}", chain.len())).map_err(GateError::Receipt)?;
    let receipt = LatticeReceipt::new(
        receipt_id,
        ts,
        actor,
        GATE_LL_RECEPTION_ACTION,
        PermissionClass::Read,
        verdict,
        evidence,
    )
    .map_err(GateError::Receipt)?;
    let outcome = chain.append(receipt).map_err(GateError::Receipt)?;
    Ok(chain.receipts()[outcome.index].clone())
}

/// Mints the companion reception-breadth receipt into `chain`: the north
/// metric's second axis, `>= k` bays inhabited. Carries the distinct bay
/// list as evidence. [`Verdict::Pass`] if [`ReceptionBreadth::meets_floor`]
/// holds for `k`, [`Verdict::Partial`] otherwise (a signal, not a hard
/// failure — see [`mint_reception_receipt`]'s doc for the same rationale).
///
/// # Errors
///
/// Returns [`GateError::Receipt`] if minting the [`ReceiptId`]/
/// [`LatticeReceipt`], or appending it to `chain`, fails.
pub fn mint_reception_breadth_receipt(
    chain: &mut ReceiptChain,
    breadth: &ReceptionBreadth,
    k: usize,
    actor: impl Into<String>,
    ts: impl Into<String>,
) -> Result<LatticeReceipt, GateError> {
    let meets = breadth.meets_floor(k);
    let mut evidence = vec![
        Evidence::new("distinct_bay_count", breadth.distinct_bay_count().to_string()),
        Evidence::new("floor_k", k.to_string()),
        Evidence::new("meets_floor", meets.to_string()),
    ];
    for (index, bay) in breadth.bays().iter().enumerate() {
        evidence.push(Evidence::new(format!("bay:{index}"), bay.clone()));
    }

    let verdict = if meets { Verdict::Pass } else { Verdict::Partial };
    let receipt_id = ReceiptId::new(format!("reception-breadth-{:04}", chain.len())).map_err(GateError::Receipt)?;
    let receipt = LatticeReceipt::new(
        receipt_id,
        ts,
        actor,
        RECEPTION_BREADTH_ACTION,
        PermissionClass::Read,
        verdict,
        evidence,
    )
    .map_err(GateError::Receipt)?;
    let outcome = chain.append(receipt).map_err(GateError::Receipt)?;
    Ok(chain.receipts()[outcome.index].clone())
}

#[cfg(test)]
mod tests {
    use ll_core::{PermissionClass, ReceiptChain, Verdict};

    use super::{
        mint_reception_breadth_receipt, mint_reception_receipt, GateError, GATE_LL_RECEPTION_ACTION,
        RECEPTION_BREADTH_ACTION,
    };
    use crate::reception::breadth::ReceptionBreadth;
    use crate::reception::interaction_ledger::InteractionLedger;
    use crate::reception::topic::{InteractionKind, ReceptionView};

    const TS: &str = "2026-07-06T12:00:00Z";

    fn new_chain() -> ReceiptChain {
        ReceiptChain::new(1_000).expect("valid interval")
    }

    // ---- mint_reception_receipt(): basic minting -----------------------------

    #[test]
    fn mint_reception_receipt_grows_the_chain_by_one() {
        let mut chain = new_chain();
        let ledger = InteractionLedger::new();
        mint_reception_receipt(&mut chain, &ledger, "tester", TS).expect("mint succeeds");
        assert_eq!(chain.len(), 1);
    }

    #[test]
    fn mint_reception_receipt_action_is_gate_ll_reception() {
        let mut chain = new_chain();
        let ledger = InteractionLedger::new();
        let receipt = mint_reception_receipt(&mut chain, &ledger, "tester", TS).expect("mint succeeds");
        assert_eq!(receipt.action, GATE_LL_RECEPTION_ACTION);
    }

    #[test]
    fn mint_reception_receipt_permission_class_is_read() {
        let mut chain = new_chain();
        let ledger = InteractionLedger::new();
        let receipt = mint_reception_receipt(&mut chain, &ledger, "tester", TS).expect("mint succeeds");
        assert_eq!(receipt.permission_class, PermissionClass::Read);
    }

    #[test]
    fn mint_reception_receipt_on_empty_ledger_is_pass_verdict() {
        let mut chain = new_chain();
        let ledger = InteractionLedger::new();
        let receipt = mint_reception_receipt(&mut chain, &ledger, "tester", TS).expect("mint succeeds");
        assert_eq!(receipt.verdict, Verdict::Pass);
    }

    #[test]
    fn mint_reception_receipt_is_partial_when_a_target_is_flagged() {
        let mut chain = new_chain();
        let mut ledger = InteractionLedger::new();
        let view = ReceptionView::new("b1", "flagged-target", InteractionKind::Clear, 0);
        ledger.record_view(&view);
        let receipt = mint_reception_receipt(&mut chain, &ledger, "tester", TS).expect("mint succeeds");
        assert_eq!(receipt.verdict, Verdict::Partial);
    }

    #[test]
    fn mint_reception_receipt_evidence_includes_ledger_target_count() {
        let mut chain = new_chain();
        let mut ledger = InteractionLedger::new();
        ledger.record_view(&ReceptionView::new("b1", "t1", InteractionKind::Act, 0));
        let receipt = mint_reception_receipt(&mut chain, &ledger, "tester", TS).expect("mint succeeds");
        let count = receipt
            .evidence
            .iter()
            .find(|e| e.kind == "ledger_target_count")
            .expect("present");
        assert_eq!(count.value, "1");
    }

    #[test]
    fn mint_reception_receipt_evidence_includes_per_target_dwell_and_rates() {
        let mut chain = new_chain();
        let mut ledger = InteractionLedger::new();
        ledger.record_view(&ReceptionView::new("b1", "pane-1", InteractionKind::Dwell, 500));
        ledger.record_view(&ReceptionView::new("b1", "pane-1", InteractionKind::Act, 0));
        let receipt = mint_reception_receipt(&mut chain, &ledger, "tester", TS).expect("mint succeeds");
        let kinds: Vec<&str> = receipt.evidence.iter().map(|e| e.kind.as_str()).collect();
        assert!(kinds.contains(&"target:pane-1:dwell_ms"));
        assert!(kinds.contains(&"target:pane-1:ignore_rate"));
        assert!(kinds.contains(&"target:pane-1:act_rate"));
        assert!(kinds.contains(&"target:pane-1:saturation"));
        let dwell = receipt
            .evidence
            .iter()
            .find(|e| e.kind == "target:pane-1:dwell_ms")
            .expect("present");
        assert_eq!(dwell.value, "500");
    }

    #[test]
    fn mint_reception_receipt_chain_verifies_after_mint() {
        let mut chain = new_chain();
        let ledger = InteractionLedger::new();
        mint_reception_receipt(&mut chain, &ledger, "tester", TS).expect("mint succeeds");
        assert!(chain.verify_full().is_ok());
    }

    #[test]
    fn two_reception_receipts_in_same_chain_get_distinct_ids() {
        let mut chain = new_chain();
        let ledger = InteractionLedger::new();
        let r1 = mint_reception_receipt(&mut chain, &ledger, "tester", TS).expect("mint succeeds");
        let r2 = mint_reception_receipt(&mut chain, &ledger, "tester", TS).expect("mint succeeds");
        assert_ne!(r1.id, r2.id);
        assert_eq!(chain.len(), 2);
        assert!(chain.verify_full().is_ok());
    }

    #[test]
    fn mint_reception_receipt_returns_a_sealed_receipt_with_hash_self() {
        let mut chain = new_chain();
        let ledger = InteractionLedger::new();
        let receipt = mint_reception_receipt(&mut chain, &ledger, "tester", TS).expect("mint succeeds");
        assert!(receipt.hash_self.is_some());
    }

    // ---- mint_reception_breadth_receipt() ---------------------------------------

    #[test]
    fn mint_breadth_receipt_action_is_reception_breadth() {
        let mut chain = new_chain();
        let breadth = ReceptionBreadth::new();
        let receipt = mint_reception_breadth_receipt(&mut chain, &breadth, 0, "tester", TS).expect("mint succeeds");
        assert_eq!(receipt.action, RECEPTION_BREADTH_ACTION);
    }

    #[test]
    fn mint_breadth_receipt_is_pass_when_floor_is_met() {
        let mut chain = new_chain();
        let mut breadth = ReceptionBreadth::new();
        breadth.record_bay("bay-1");
        breadth.record_bay("bay-2");
        let receipt = mint_reception_breadth_receipt(&mut chain, &breadth, 2, "tester", TS).expect("mint succeeds");
        assert_eq!(receipt.verdict, Verdict::Pass);
    }

    #[test]
    fn mint_breadth_receipt_is_partial_when_floor_is_not_met() {
        let mut chain = new_chain();
        let mut breadth = ReceptionBreadth::new();
        breadth.record_bay("bay-1");
        let receipt = mint_reception_breadth_receipt(&mut chain, &breadth, 5, "tester", TS).expect("mint succeeds");
        assert_eq!(receipt.verdict, Verdict::Partial);
    }

    #[test]
    fn mint_breadth_receipt_evidence_lists_every_inhabited_bay() {
        let mut chain = new_chain();
        let mut breadth = ReceptionBreadth::new();
        breadth.record_bay("bay-a");
        breadth.record_bay("bay-b");
        let receipt = mint_reception_breadth_receipt(&mut chain, &breadth, 2, "tester", TS).expect("mint succeeds");
        let values: Vec<&str> = receipt
            .evidence
            .iter()
            .filter(|e| e.kind.starts_with("bay:"))
            .map(|e| e.value.as_str())
            .collect();
        assert_eq!(values, vec!["bay-a", "bay-b"]);
    }

    #[test]
    fn mint_breadth_receipt_evidence_records_the_supplied_k() {
        let mut chain = new_chain();
        let breadth = ReceptionBreadth::new();
        let receipt = mint_reception_breadth_receipt(&mut chain, &breadth, 7, "tester", TS).expect("mint succeeds");
        let floor = receipt.evidence.iter().find(|e| e.kind == "floor_k").expect("present");
        assert_eq!(floor.value, "7");
    }

    #[test]
    fn mint_breadth_receipt_chain_verifies_after_mint() {
        let mut chain = new_chain();
        let breadth = ReceptionBreadth::new();
        mint_reception_breadth_receipt(&mut chain, &breadth, 0, "tester", TS).expect("mint succeeds");
        assert!(chain.verify_full().is_ok());
    }

    #[test]
    fn both_receipt_kinds_coexist_chain_valid_in_the_same_chain() {
        let mut chain = new_chain();
        let mut ledger = InteractionLedger::new();
        let mut breadth = ReceptionBreadth::new();
        ledger.record_view(&ReceptionView::new("b1", "t1", InteractionKind::Act, 0));
        breadth.record_bay("b1");
        mint_reception_receipt(&mut chain, &ledger, "tester", TS).expect("mint succeeds");
        mint_reception_breadth_receipt(&mut chain, &breadth, 1, "tester", TS).expect("mint succeeds");
        assert_eq!(chain.len(), 2);
        assert!(chain.verify_full().is_ok());
    }

    // ---- CRITICAL BOUNDARY: never an MVP claim, never a gate-map edit ---------

    #[test]
    fn mint_reception_receipt_evidence_never_contains_mvp_claim_strings() {
        let mut chain = new_chain();
        let mut ledger = InteractionLedger::new();
        ledger.record_view(&ReceptionView::new("b1", "t1", InteractionKind::Clear, 0));
        let receipt = mint_reception_receipt(&mut chain, &ledger, "tester", TS).expect("mint succeeds");
        let json = receipt.to_json().expect("serializes");
        assert!(
            !json.to_lowercase().contains("mvp"),
            "GATE-LL-RECEPTION receipts must never claim MVP status (boundary: MVP-blocking stays TBC-at-T0.0)"
        );
    }

    #[test]
    fn mint_breadth_receipt_evidence_never_contains_mvp_claim_strings() {
        let mut chain = new_chain();
        let mut breadth = ReceptionBreadth::new();
        breadth.record_bay("bay-1");
        let receipt = mint_reception_breadth_receipt(&mut chain, &breadth, 2, "tester", TS).expect("mint succeeds");
        let json = receipt.to_json().expect("serializes");
        assert!(
            !json.to_lowercase().contains("mvp"),
            "reception-breadth receipts must never claim MVP status"
        );
    }

    #[test]
    fn gate_actions_themselves_carry_no_mvp_substring() {
        assert!(!GATE_LL_RECEPTION_ACTION.to_lowercase().contains("mvp"));
        assert!(!RECEPTION_BREADTH_ACTION.to_lowercase().contains("mvp"));
    }

    // ---- evidence-key injection refusal (cross-family SHO P3 LOW finding) -----

    #[test]
    fn mint_reception_receipt_refuses_a_target_containing_a_newline() {
        let mut chain = new_chain();
        let mut ledger = InteractionLedger::new();
        ledger.record_view(&ReceptionView::new(
            "b1",
            "pane-1\ntarget:forged:evidence_kind=true",
            InteractionKind::Act,
            0,
        ));
        let result = mint_reception_receipt(&mut chain, &ledger, "tester", TS);
        assert!(matches!(result, Err(GateError::TargetContainsControlChar { .. })));
        assert_eq!(chain.len(), 0, "a refused mint must never append a receipt");
    }

    #[test]
    fn target_control_char_error_display_escapes_the_newline_it_rejects() {
        // The error that refuses a control-char target must not itself
        // re-echo that character verbatim: a logged/printed error string
        // for a newline-bearing target must stay single-line (escaped).
        let err = GateError::TargetContainsControlChar {
            target: "pane-1\ntarget:forged".to_string(),
            offending_char: '\n',
        };
        let rendered = err.to_string();
        assert!(
            !rendered.contains('\n'),
            "error Display must escape the offending control char, got: {rendered:?}"
        );
        assert!(
            rendered.contains("\\n"),
            "error Display must show the escaped form of the newline"
        );
    }

    #[test]
    fn mint_reception_receipt_refuses_a_target_containing_a_control_character() {
        let mut chain = new_chain();
        let mut ledger = InteractionLedger::new();
        ledger.record_view(&ReceptionView::new("b1", "pane-\u{0007}bell", InteractionKind::Act, 0));
        let result = mint_reception_receipt(&mut chain, &ledger, "tester", TS);
        assert!(matches!(result, Err(GateError::TargetContainsControlChar { .. })));
    }

    #[test]
    fn mint_reception_receipt_refuses_a_target_containing_a_carriage_return() {
        let mut chain = new_chain();
        let mut ledger = InteractionLedger::new();
        ledger.record_view(&ReceptionView::new("b1", "pane-1\rtarget:injected", InteractionKind::Act, 0));
        let result = mint_reception_receipt(&mut chain, &ledger, "tester", TS);
        assert!(matches!(result, Err(GateError::TargetContainsControlChar { .. })));
    }

    #[test]
    fn mint_reception_receipt_accepts_plain_ascii_targets_unchanged() {
        // Regression guard: the control-char refusal must never
        // false-positive on ordinary printable targets.
        let mut chain = new_chain();
        let mut ledger = InteractionLedger::new();
        ledger.record_view(&ReceptionView::new("b1", "pane-1", InteractionKind::Act, 0));
        let receipt = mint_reception_receipt(&mut chain, &ledger, "tester", TS).expect("plain target must mint fine");
        assert_eq!(chain.len(), 1);
        assert_eq!(receipt.action, GATE_LL_RECEPTION_ACTION);
    }

    #[test]
    fn target_contains_control_char_error_message_includes_the_target() {
        let err = GateError::TargetContainsControlChar {
            target: "pane-1".to_string(),
            offending_char: '\n',
        };
        assert!(err.to_string().contains("pane-1"));
    }

    // ---- GateError shape ---------------------------------------------------------

    #[test]
    fn gate_error_equality_is_structural() {
        let a = GateError::Receipt(ll_core::CoreError::EmptyChain);
        let b = GateError::Receipt(ll_core::CoreError::EmptyChain);
        assert_eq!(a, b);
    }

    #[test]
    fn gate_error_display_wraps_the_underlying_core_error() {
        let err = GateError::Receipt(ll_core::CoreError::EmptyChain);
        assert!(err.to_string().contains("GATE-LL-RECEPTION receipt mint/append failed"));
    }
}
