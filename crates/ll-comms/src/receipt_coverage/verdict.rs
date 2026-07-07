//! `CoverageVerdict`/`CoverageReport` — the receipt-coverage audit's result
//! shape (T4.6, R-15/NA-5 → Warden invariant #9, GATE-LL-4 hermetic
//! criterion #6).
//!
//! # Frozen shared contract (D4)
//!
//! Minted by the P4 A1 architect pass so Warden Glass (`ll-glass`, T4.4b)
//! can render invariant #9 ("receipt-coverage audit rides `gate-map.toml`'s
//! expected-receipts list") from these types without depending on
//! [`super::reconciler`]'s (T4.6's own write lease) gate-map-parsing
//! internals.
//!
//! # The metric this mechanizes
//!
//! `specs/COMMS_COORDINATION.md`'s "no green without receipt" law has, until
//! now, been a per-session discipline (a human/agent checking receipts
//! exist). [`CoverageVerdict`] makes it a standing invariant: it is not
//! enough that receipts exist — every *expected* receipt-producing event
//! (as declared by `gates/gate-map.toml`'s `required_receipts`) must have
//! produced one.

/// The result of reconciling one expected receipt-producing event against
/// the receipts chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoverageVerdict {
    /// The expected receipt for this event was found in the chain.
    Covered {
        /// The event this verdict covers.
        event: String,
    },
    /// An expected receipt-producing event has no matching receipt in the
    /// chain — the audit REDDENS (GATE-LL-4 hermetic criterion #6: "event
    /// WITHOUT receipt (seeded fail-open fixture) -> audit REDDENS").
    Missing {
        /// The event that was expected to produce a receipt.
        event: String,
        /// The receipt `action` string that was expected but never
        /// appeared.
        expected_action: String,
    },
}

impl CoverageVerdict {
    /// Returns `true` if this verdict is [`Self::Covered`].
    #[must_use]
    pub fn is_covered(&self) -> bool {
        matches!(self, Self::Covered { .. })
    }

    /// Returns the event name this verdict is about, regardless of variant.
    #[must_use]
    pub fn event(&self) -> &str {
        match self {
            Self::Covered { event } | Self::Missing { event, .. } => event,
        }
    }
}

/// A batch reconciliation outcome: one [`CoverageVerdict`] per event
/// `gates/gate-map.toml` declares an expected receipt for.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CoverageReport {
    /// One verdict per expected event, in the order the reconciler visited
    /// them.
    pub verdicts: Vec<CoverageVerdict>,
}

impl CoverageReport {
    /// Builds a report from a batch of verdicts.
    #[must_use]
    pub fn new(verdicts: Vec<CoverageVerdict>) -> Self {
        Self { verdicts }
    }

    /// Returns `true` only if every verdict in this report is
    /// [`CoverageVerdict::Covered`] — the audit's overall green/red state
    /// (GATE-LL-4 hermetic criterion #6).
    #[must_use]
    pub fn all_covered(&self) -> bool {
        self.verdicts.iter().all(CoverageVerdict::is_covered)
    }

    /// Returns the number of [`CoverageVerdict::Missing`] entries.
    #[must_use]
    pub fn missing_count(&self) -> usize {
        self.verdicts.iter().filter(|v| !v.is_covered()).count()
    }

    /// Returns the event names of every [`CoverageVerdict::Missing`] entry,
    /// in report order — what Warden Glass (T4.4b) surfaces as its
    /// invariant #9 row detail.
    #[must_use]
    pub fn missing_events(&self) -> Vec<&str> {
        self.verdicts
            .iter()
            .filter(|v| !v.is_covered())
            .map(CoverageVerdict::event)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::{CoverageReport, CoverageVerdict};

    fn covered(event: &str) -> CoverageVerdict {
        CoverageVerdict::Covered { event: event.to_string() }
    }

    fn missing(event: &str, expected_action: &str) -> CoverageVerdict {
        CoverageVerdict::Missing {
            event: event.to_string(),
            expected_action: expected_action.to_string(),
        }
    }

    // ---- CoverageVerdict ------------------------------------------------------

    #[test]
    fn covered_is_covered() {
        assert!(covered("gate.seal").is_covered());
    }

    #[test]
    fn missing_is_not_covered() {
        assert!(!missing("gate.seal", "gate.seal.receipt").is_covered());
    }

    #[test]
    fn event_accessor_returns_the_event_name_for_both_variants() {
        assert_eq!(covered("e1").event(), "e1");
        assert_eq!(missing("e2", "action").event(), "e2");
    }

    #[test]
    fn coverage_verdict_equality_is_structural() {
        assert_eq!(covered("e1"), covered("e1"));
        assert_ne!(covered("e1"), covered("e2"));
        assert_ne!(covered("e1"), missing("e1", "a"));
    }

    // ---- CoverageReport ---------------------------------------------------------

    #[test]
    fn empty_report_is_all_covered_and_has_zero_missing() {
        let report = CoverageReport::default();
        assert!(report.all_covered());
        assert_eq!(report.missing_count(), 0);
        assert!(report.missing_events().is_empty());
    }

    #[test]
    fn a_report_with_only_covered_verdicts_is_all_covered() {
        let report = CoverageReport::new(vec![covered("e1"), covered("e2")]);
        assert!(report.all_covered());
        assert_eq!(report.missing_count(), 0);
    }

    #[test]
    fn a_single_missing_verdict_turns_the_report_red() {
        let report = CoverageReport::new(vec![covered("e1"), missing("e2", "e2.receipt")]);
        assert!(!report.all_covered());
        assert_eq!(report.missing_count(), 1);
        assert_eq!(report.missing_events(), vec!["e2"]);
    }

    #[test]
    fn missing_count_counts_every_missing_entry() {
        let report = CoverageReport::new(vec![
            missing("e1", "a1"),
            covered("e2"),
            missing("e3", "a3"),
        ]);
        assert_eq!(report.missing_count(), 2);
    }

    #[test]
    fn missing_events_preserves_report_order() {
        let report = CoverageReport::new(vec![
            missing("e1", "a1"),
            covered("e2"),
            missing("e3", "a3"),
        ]);
        assert_eq!(report.missing_events(), vec!["e1", "e3"]);
    }

    #[test]
    fn report_is_cloneable_and_structurally_comparable() {
        let a = CoverageReport::new(vec![covered("e1")]);
        let b = a.clone();
        assert_eq!(a, b);
    }

    #[test]
    fn a_seeded_fail_open_fixture_event_without_a_receipt_reddens_the_report() {
        // Mirrors GATE-LL-4 hermetic criterion #6's fixture shape directly:
        // an event that gate-map.toml expects a receipt for, but the chain
        // never produced one.
        let report = CoverageReport::new(vec![missing("gate.seal", "gate.seal.receipt")]);
        assert!(!report.all_covered(), "a missing expected receipt must reden the audit");
    }
}
