//! Scoring ledger (T2.4): receipt-backed [`ScoringRow`]s appended into a
//! [`ScoringLedger`], plus computed-view indices whose formula is always
//! stored **visibly beside** the value it produced (the visible-formula
//! law: a computed index is never a bare number with a hidden derivation).
//!
//! ## Shape
//!
//! Every [`ScoringRow`] carries the [`ll_core::ReceiptId`] of the receipt
//! that backs its measurement — the row is a claim, the receipt is the
//! proof the claim is attached to (`ll-core`'s "no green without receipt"
//! law, extended here from actions to measurements). [`ScoringLedger`] is
//! append-only (rows are never mutated or removed once appended) and
//! automatically maintains two built-in computed views per row name —
//! `"latest:<name>"` (the most recently appended value for that name) and
//! `"mean:<name>"` (the arithmetic mean of every value appended under that
//! name) — plus any caller-registered weighted composite views
//! ([`ScoringLedger::register_composite_view`]). [`ScoringLedger::computed_index`]
//! is the single read path for all of them: it always returns the value
//! *and* the formula string that produced it, side by side.

use std::collections::BTreeMap;

use ll_core::ReceiptId;
use thiserror::Error;

/// The single error type returned by every fallible [`ScoringRow`]/
/// [`ScoringLedger`] operation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ScoringError {
    /// A [`ScoringRow`]'s `name` was blank or whitespace-only.
    #[error("scoring row name must not be blank")]
    BlankName,
    /// A [`ScoringRow`]'s `formula` was blank or whitespace-only — the
    /// visible-formula law forbids an unlabeled value.
    #[error("scoring row formula must not be blank")]
    BlankFormula,
    /// A [`ScoringRow`]'s `value` was not finite (`NaN`/`+-Infinity`
    /// refused — a scoring measurement must be a real number).
    #[error("scoring row '{name}' value '{value_repr}' is not finite (NaN/Infinity refused)")]
    NonFiniteValue {
        /// The offending row's name.
        name: String,
        /// The rejected value's `Display` representation (kept as a string,
        /// not the raw `f64`, so this error stays a well-behaved `Eq` type —
        /// `NaN != NaN` under `f64`'s `PartialEq` would otherwise make this
        /// variant untestable via `assert_eq!`).
        value_repr: String,
    },
    /// [`ScoringLedger::register_composite_view`]'s `view_name` was blank
    /// or whitespace-only.
    #[error("computed view name must not be blank")]
    BlankViewName,
    /// [`ScoringLedger::register_composite_view`] was given an empty
    /// `inputs` list — a computed view must combine at least one input row.
    #[error("computed view '{0}' has no input rows")]
    EmptyView(String),
    /// [`ScoringLedger::register_composite_view`] referenced an input row
    /// name with no rows appended for it yet.
    #[error("computed view '{view}' references unknown input row name '{input}'")]
    UnknownInput {
        /// The view being registered.
        view: String,
        /// The unrecognized input row name.
        input: String,
    },
}

/// One receipt-backed scoring measurement.
///
/// Construct via [`Self::new`] (validated); [`ScoringLedger::append`]
/// re-validates before appending (defense in depth, mirroring
/// `ll_core::chain::ReceiptChain::append`'s re-validation of every receipt).
#[derive(Debug, Clone, PartialEq)]
pub struct ScoringRow {
    /// The metric name this row measures (e.g. `"coherence"`).
    pub name: String,
    /// The measured value.
    pub value: f64,
    /// A human-readable formula string describing how `value` was derived
    /// (the visible-formula law: never a bare number with a hidden
    /// derivation, even for a "raw" base measurement — e.g.
    /// `"raw_measurement"` or `"true_positive / (true_positive + false_positive)"`).
    pub formula: String,
    /// The receipt backing this measurement.
    pub receipt_id: ReceiptId,
}

impl ScoringRow {
    /// Builds a new, validated `ScoringRow`.
    ///
    /// # Errors
    ///
    /// Returns [`ScoringError::BlankName`] if `name` is blank,
    /// [`ScoringError::BlankFormula`] if `formula` is blank, or
    /// [`ScoringError::NonFiniteValue`] if `value` is `NaN` or infinite.
    pub fn new(
        name: impl Into<String>,
        value: f64,
        formula: impl Into<String>,
        receipt_id: ReceiptId,
    ) -> Result<Self, ScoringError> {
        let row = Self {
            name: name.into(),
            value,
            formula: formula.into(),
            receipt_id,
        };
        row.validate()?;
        Ok(row)
    }

    /// Validates this row's fields: `name`/`formula` non-blank, `value`
    /// finite.
    ///
    /// # Errors
    ///
    /// Returns [`ScoringError::BlankName`], [`ScoringError::BlankFormula`],
    /// or [`ScoringError::NonFiniteValue`] for the corresponding defect.
    pub fn validate(&self) -> Result<(), ScoringError> {
        if self.name.trim().is_empty() {
            return Err(ScoringError::BlankName);
        }
        if self.formula.trim().is_empty() {
            return Err(ScoringError::BlankFormula);
        }
        if !self.value.is_finite() {
            return Err(ScoringError::NonFiniteValue {
                name: self.name.clone(),
                value_repr: self.value.to_string(),
            });
        }
        Ok(())
    }
}

/// One computed-view index: a value stored **beside** the visible formula
/// string that produced it (the visible-formula law).
#[derive(Debug, Clone, PartialEq)]
struct ComputedView {
    formula: String,
    value: f64,
}

/// Builds the canonical, deterministic formula string for a weighted-sum
/// composite view: `"w0*name0 + w1*name1 + ..."`, four-decimal weights so
/// the string is stable and readable regardless of input weight precision.
fn weighted_formula(inputs: &[(String, f64)]) -> String {
    inputs
        .iter()
        .map(|(name, weight)| format!("{weight:.4}*{name}"))
        .collect::<Vec<_>>()
        .join(" + ")
}

/// An append-only ledger of receipt-backed [`ScoringRow`]s, with
/// automatically maintained `"latest:<name>"`/`"mean:<name>"` computed
/// views plus caller-registered weighted composite views — every view
/// readable only through [`Self::computed_index`], which always returns
/// the value and its visible formula together.
#[derive(Debug, Clone, Default)]
pub struct ScoringLedger {
    rows: Vec<ScoringRow>,
    views: BTreeMap<String, ComputedView>,
    composite_defs: BTreeMap<String, Vec<(String, f64)>>,
}

impl ScoringLedger {
    /// Builds a new, empty scoring ledger.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns every row appended so far, in append order.
    #[must_use]
    pub fn rows(&self) -> &[ScoringRow] {
        &self.rows
    }

    /// Returns the number of rows appended so far.
    #[must_use]
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    /// Returns `true` if no rows have been appended.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// Returns the most recently appended value for `name`, if any row with
    /// that name has been appended.
    #[must_use]
    pub fn latest_value(&self, name: &str) -> Option<f64> {
        self.rows
            .iter()
            .rev()
            .find(|r| r.name == name)
            .map(|r| r.value)
    }

    /// Appends `row` to the ledger: validates it, records it, and refreshes
    /// the built-in `"latest:<name>"`/`"mean:<name>"` computed views for
    /// `row.name`, then every registered composite view (a composite view
    /// may reference a row name whose latest value just changed).
    ///
    /// # Errors
    ///
    /// Returns [`ScoringError::BlankName`], [`ScoringError::BlankFormula`],
    /// or [`ScoringError::NonFiniteValue`] if `row` fails
    /// [`ScoringRow::validate`].
    pub fn append(&mut self, row: ScoringRow) -> Result<(), ScoringError> {
        row.validate()?;
        let name = row.name.clone();
        self.rows.push(row);

        let latest = self.latest_value(&name).unwrap_or(0.0);
        self.views.insert(
            format!("latest:{name}"),
            ComputedView {
                formula: format!("latest({name})"),
                value: latest,
            },
        );

        let matching: Vec<f64> = self
            .rows
            .iter()
            .filter(|r| r.name == name)
            .map(|r| r.value)
            .collect();
        let count = u32::try_from(matching.len()).unwrap_or(u32::MAX);
        let sum: f64 = matching.iter().sum();
        // `f64::from(u32)` is lossless (f64's 52-bit mantissa covers every
        // u32 value exactly), unlike an `as f64` cast on a wider integer —
        // the same idiom `ll_daemon::mirror::density_per_minute` uses.
        let mean = sum / f64::from(count);
        self.views.insert(
            format!("mean:{name}"),
            ComputedView {
                formula: format!("mean({name}) = sum({name})/count({name})"),
                value: mean,
            },
        );

        self.recompute_composite_views();
        Ok(())
    }

    /// Registers (or replaces) a named weighted-composite computed view:
    /// `value = sum(weight_i * latest_value(name_i))`, computed with FMA
    /// accumulation, with a formula string built deterministically from
    /// `inputs`. Recomputed automatically on every subsequent
    /// [`Self::append`] (never goes stale).
    ///
    /// Registering an already-existing `view_name` replaces its prior
    /// definition outright (last registration wins) — this is a deliberate,
    /// visible overwrite, not a silent merge.
    ///
    /// # Errors
    ///
    /// Returns [`ScoringError::BlankViewName`] if `view_name` is blank,
    /// [`ScoringError::EmptyView`] if `inputs` is empty, or
    /// [`ScoringError::UnknownInput`] if any input row name has no rows
    /// appended for it yet.
    pub fn register_composite_view(
        &mut self,
        view_name: impl Into<String>,
        inputs: Vec<(String, f64)>,
    ) -> Result<(), ScoringError> {
        let view_name = view_name.into();
        if view_name.trim().is_empty() {
            return Err(ScoringError::BlankViewName);
        }
        if inputs.is_empty() {
            return Err(ScoringError::EmptyView(view_name));
        }
        for (input_name, _weight) in &inputs {
            if self.latest_value(input_name).is_none() {
                return Err(ScoringError::UnknownInput {
                    view: view_name,
                    input: input_name.clone(),
                });
            }
        }
        let value = self.weighted_value(&inputs);
        let formula = weighted_formula(&inputs);
        // `inputs` is moved (not cloned) into `composite_defs` here — this
        // is the ONE place ownership is actually consumed, now that both
        // `value`/`formula` have already been computed from a borrow.
        self.composite_defs.insert(view_name.clone(), inputs);
        self.views
            .insert(view_name, ComputedView { formula, value });
        Ok(())
    }

    /// Looks up a computed view by name, returning `(value, formula)` —
    /// both the automatically-maintained `"latest:<name>"`/`"mean:<name>"`
    /// views and any [`Self::register_composite_view`]-registered view
    /// share this one read path.
    #[must_use]
    pub fn computed_index(&self, name: &str) -> Option<(f64, &str)> {
        self.views.get(name).map(|v| (v.value, v.formula.as_str()))
    }

    fn weighted_value(&self, inputs: &[(String, f64)]) -> f64 {
        inputs.iter().fold(0.0_f64, |acc, (name, weight)| {
            let v = self.latest_value(name).unwrap_or(0.0);
            v.mul_add(*weight, acc)
        })
    }

    fn recompute_composite_views(&mut self) {
        let view_names: Vec<String> = self.composite_defs.keys().cloned().collect();
        for view_name in view_names {
            let Some(inputs) = self.composite_defs.get(&view_name).cloned() else {
                continue;
            };
            let value = self.weighted_value(&inputs);
            self.views.insert(
                view_name,
                ComputedView {
                    formula: weighted_formula(&inputs),
                    value,
                },
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use ll_core::ReceiptId;

    use super::{ScoringError, ScoringLedger, ScoringRow};

    fn rid(id: &str) -> ReceiptId {
        ReceiptId::new(id).expect("valid receipt id")
    }

    fn row(name: &str, value: f64, receipt: &str) -> ScoringRow {
        ScoringRow::new(name, value, format!("raw({name})"), rid(receipt)).expect("valid row")
    }

    // ---- ScoringRow::new / validate --------------------------------------

    #[test]
    fn new_builds_a_well_formed_row() {
        let r = row("coherence", 0.9, "r-1");
        assert_eq!(r.name, "coherence");
        assert!((r.value - 0.9).abs() < f64::EPSILON);
        assert_eq!(r.formula, "raw(coherence)");
        assert_eq!(r.receipt_id.as_str(), "r-1");
    }

    #[test]
    fn new_rejects_blank_name() {
        let err = ScoringRow::new("   ", 1.0, "formula", rid("r-1")).expect_err("must fail");
        assert_eq!(err, ScoringError::BlankName);
    }

    #[test]
    fn new_rejects_empty_name() {
        let err = ScoringRow::new("", 1.0, "formula", rid("r-1")).expect_err("must fail");
        assert_eq!(err, ScoringError::BlankName);
    }

    #[test]
    fn new_rejects_blank_formula() {
        let err = ScoringRow::new("name", 1.0, "   ", rid("r-1")).expect_err("must fail");
        assert_eq!(err, ScoringError::BlankFormula);
    }

    #[test]
    fn new_rejects_nan_value() {
        let err = ScoringRow::new("name", f64::NAN, "formula", rid("r-1")).expect_err("must fail");
        assert!(matches!(err, ScoringError::NonFiniteValue { name, .. } if name == "name"));
    }

    #[test]
    fn new_rejects_positive_infinity() {
        let err =
            ScoringRow::new("name", f64::INFINITY, "formula", rid("r-1")).expect_err("must fail");
        assert!(matches!(err, ScoringError::NonFiniteValue { .. }));
    }

    #[test]
    fn new_rejects_negative_infinity() {
        let err = ScoringRow::new("name", f64::NEG_INFINITY, "formula", rid("r-1"))
            .expect_err("must fail");
        assert!(matches!(err, ScoringError::NonFiniteValue { .. }));
    }

    #[test]
    fn new_accepts_zero_value() {
        assert!(ScoringRow::new("name", 0.0, "formula", rid("r-1")).is_ok());
    }

    #[test]
    fn new_accepts_negative_value() {
        assert!(ScoringRow::new("name", -5.5, "formula", rid("r-1")).is_ok());
    }

    #[test]
    fn validate_matches_new_for_a_hand_built_row() {
        let good = row("name", 1.0, "r-1");
        assert!(good.validate().is_ok());
    }

    #[test]
    fn non_finite_value_error_message_names_the_row() {
        let err = ScoringRow::new("throughput", f64::NAN, "f", rid("r-1")).expect_err("must fail");
        assert!(err.to_string().contains("throughput"));
    }

    #[test]
    fn non_finite_value_error_is_eq_comparable_despite_nan_payload() {
        // The whole point of storing `value_repr: String` rather than raw
        // `f64`: NaN != NaN under f64's PartialEq would otherwise make this
        // variant untestable via assert_eq!.
        let a = ScoringRow::new("x", f64::NAN, "f", rid("r-1")).expect_err("must fail");
        let b = ScoringRow::new("x", f64::NAN, "f", rid("r-2")).expect_err("must fail");
        assert_eq!(a, b);
    }

    // ---- ScoringLedger::append --------------------------------------------

    #[test]
    fn new_ledger_is_empty() {
        let ledger = ScoringLedger::new();
        assert!(ledger.is_empty());
        assert_eq!(ledger.len(), 0);
    }

    #[test]
    fn append_adds_a_row() {
        let mut ledger = ScoringLedger::new();
        ledger
            .append(row("coherence", 0.5, "r-1"))
            .expect("appends");
        assert_eq!(ledger.len(), 1);
        assert!(!ledger.is_empty());
    }

    #[test]
    fn append_rejects_invalid_row_and_does_not_mutate_ledger() {
        let mut ledger = ScoringLedger::new();
        let bad = ScoringRow {
            name: String::new(),
            value: 1.0,
            formula: "f".to_string(),
            receipt_id: rid("r-1"),
        };
        let err = ledger.append(bad).expect_err("must fail");
        assert_eq!(err, ScoringError::BlankName);
        assert!(ledger.is_empty());
    }

    #[test]
    fn append_preserves_rows_in_order() {
        let mut ledger = ScoringLedger::new();
        ledger.append(row("a", 1.0, "r-1")).expect("appends");
        ledger.append(row("b", 2.0, "r-2")).expect("appends");
        assert_eq!(ledger.rows()[0].name, "a");
        assert_eq!(ledger.rows()[1].name, "b");
    }

    #[test]
    fn latest_value_returns_none_for_unknown_name() {
        let ledger = ScoringLedger::new();
        assert_eq!(ledger.latest_value("nope"), None);
    }

    #[test]
    fn latest_value_returns_the_most_recent_row_for_that_name() {
        let mut ledger = ScoringLedger::new();
        ledger.append(row("x", 1.0, "r-1")).expect("appends");
        ledger.append(row("x", 2.0, "r-2")).expect("appends");
        assert_eq!(ledger.latest_value("x"), Some(2.0));
    }

    #[test]
    fn latest_value_ignores_rows_under_other_names() {
        let mut ledger = ScoringLedger::new();
        ledger.append(row("x", 1.0, "r-1")).expect("appends");
        ledger.append(row("y", 99.0, "r-2")).expect("appends");
        assert_eq!(ledger.latest_value("x"), Some(1.0));
    }

    // ---- built-in "latest:<name>" view ------------------------------------

    #[test]
    fn latest_view_is_populated_after_first_append() {
        let mut ledger = ScoringLedger::new();
        ledger
            .append(row("coherence", 0.75, "r-1"))
            .expect("appends");
        let (value, formula) = ledger
            .computed_index("latest:coherence")
            .expect("view exists");
        assert!((value - 0.75).abs() < f64::EPSILON);
        assert_eq!(formula, "latest(coherence)");
    }

    #[test]
    fn latest_view_updates_on_subsequent_append() {
        let mut ledger = ScoringLedger::new();
        ledger
            .append(row("coherence", 0.5, "r-1"))
            .expect("appends");
        ledger
            .append(row("coherence", 0.9, "r-2"))
            .expect("appends");
        let (value, _) = ledger
            .computed_index("latest:coherence")
            .expect("view exists");
        assert!((value - 0.9).abs() < f64::EPSILON);
    }

    #[test]
    fn latest_view_formula_is_visible_and_names_the_metric() {
        let mut ledger = ScoringLedger::new();
        ledger
            .append(row("throughput", 42.0, "r-1"))
            .expect("appends");
        let (_, formula) = ledger
            .computed_index("latest:throughput")
            .expect("view exists");
        assert!(formula.contains("throughput"));
    }

    #[test]
    fn latest_view_is_independent_per_metric_name() {
        let mut ledger = ScoringLedger::new();
        ledger.append(row("a", 1.0, "r-1")).expect("appends");
        ledger.append(row("b", 2.0, "r-2")).expect("appends");
        assert!((ledger.computed_index("latest:a").expect("view").0 - 1.0).abs() < 1e-9);
        assert!((ledger.computed_index("latest:b").expect("view").0 - 2.0).abs() < 1e-9);
    }

    // ---- built-in "mean:<name>" view --------------------------------------

    #[test]
    fn mean_view_equals_the_single_value_after_one_append() {
        let mut ledger = ScoringLedger::new();
        ledger.append(row("x", 4.0, "r-1")).expect("appends");
        let (value, _) = ledger.computed_index("mean:x").expect("view exists");
        assert!((value - 4.0).abs() < f64::EPSILON);
    }

    #[test]
    fn mean_view_averages_across_appends_of_the_same_name() {
        let mut ledger = ScoringLedger::new();
        ledger.append(row("x", 2.0, "r-1")).expect("appends");
        ledger.append(row("x", 4.0, "r-2")).expect("appends");
        ledger.append(row("x", 6.0, "r-3")).expect("appends");
        let (value, _) = ledger.computed_index("mean:x").expect("view exists");
        assert!((value - 4.0).abs() < 1e-9);
    }

    #[test]
    fn mean_view_does_not_mix_across_different_metric_names() {
        let mut ledger = ScoringLedger::new();
        ledger.append(row("x", 10.0, "r-1")).expect("appends");
        ledger.append(row("y", 0.0, "r-2")).expect("appends");
        let (value, _) = ledger.computed_index("mean:x").expect("view exists");
        assert!((value - 10.0).abs() < f64::EPSILON);
    }

    #[test]
    fn mean_view_formula_is_visible_and_describes_the_computation() {
        let mut ledger = ScoringLedger::new();
        ledger.append(row("density", 3.0, "r-1")).expect("appends");
        let (_, formula) = ledger.computed_index("mean:density").expect("view exists");
        assert!(formula.contains("mean"));
        assert!(formula.contains("density"));
    }

    // ---- computed_index() on unknown / uninitialized views --------------

    #[test]
    fn computed_index_returns_none_for_unknown_view() {
        let ledger = ScoringLedger::new();
        assert_eq!(ledger.computed_index("does-not-exist"), None);
    }

    #[test]
    fn computed_index_returns_none_before_any_append() {
        let ledger = ScoringLedger::new();
        assert_eq!(ledger.computed_index("latest:x"), None);
    }

    // ---- register_composite_view -----------------------------------------

    #[test]
    fn register_composite_view_rejects_blank_name() {
        let mut ledger = ScoringLedger::new();
        ledger.append(row("a", 1.0, "r-1")).expect("appends");
        let err = ledger
            .register_composite_view("   ", vec![("a".to_string(), 1.0)])
            .expect_err("must fail");
        assert_eq!(err, ScoringError::BlankViewName);
    }

    #[test]
    fn register_composite_view_rejects_empty_inputs() {
        let mut ledger = ScoringLedger::new();
        let err = ledger
            .register_composite_view("composite", vec![])
            .expect_err("must fail");
        assert_eq!(err, ScoringError::EmptyView("composite".to_string()));
    }

    #[test]
    fn register_composite_view_rejects_unknown_input_name() {
        let mut ledger = ScoringLedger::new();
        ledger.append(row("a", 1.0, "r-1")).expect("appends");
        let err = ledger
            .register_composite_view(
                "composite",
                vec![("a".to_string(), 0.5), ("ghost".to_string(), 0.5)],
            )
            .expect_err("must fail");
        assert_eq!(
            err,
            ScoringError::UnknownInput {
                view: "composite".to_string(),
                input: "ghost".to_string(),
            }
        );
    }

    #[test]
    fn register_composite_view_computes_a_weighted_sum() {
        let mut ledger = ScoringLedger::new();
        ledger.append(row("a", 10.0, "r-1")).expect("appends");
        ledger.append(row("b", 20.0, "r-2")).expect("appends");
        ledger
            .register_composite_view(
                "composite",
                vec![("a".to_string(), 0.4), ("b".to_string(), 0.6)],
            )
            .expect("registers");
        let (value, _) = ledger.computed_index("composite").expect("view exists");
        // 0.4*10 + 0.6*20 = 4 + 12 = 16
        assert!((value - 16.0).abs() < 1e-9);
    }

    #[test]
    fn register_composite_view_formula_is_visible_and_matches_inputs() {
        let mut ledger = ScoringLedger::new();
        ledger.append(row("a", 1.0, "r-1")).expect("appends");
        ledger.append(row("b", 1.0, "r-2")).expect("appends");
        ledger
            .register_composite_view(
                "composite",
                vec![("a".to_string(), 0.25), ("b".to_string(), 0.75)],
            )
            .expect("registers");
        let (_, formula) = ledger.computed_index("composite").expect("view exists");
        assert_eq!(formula, "0.2500*a + 0.7500*b");
    }

    #[test]
    fn register_composite_view_recomputes_on_subsequent_append() {
        let mut ledger = ScoringLedger::new();
        ledger.append(row("a", 10.0, "r-1")).expect("appends");
        ledger
            .register_composite_view("composite", vec![("a".to_string(), 1.0)])
            .expect("registers");
        assert!((ledger.computed_index("composite").expect("view").0 - 10.0).abs() < 1e-9);
        ledger.append(row("a", 50.0, "r-2")).expect("appends");
        assert!(
            (ledger.computed_index("composite").expect("view").0 - 50.0).abs() < 1e-9,
            "composite view must stay live, never stale"
        );
    }

    #[test]
    fn register_composite_view_reacts_only_to_appends_of_its_own_inputs() {
        let mut ledger = ScoringLedger::new();
        ledger.append(row("a", 10.0, "r-1")).expect("appends");
        ledger.append(row("b", 5.0, "r-2")).expect("appends");
        ledger
            .register_composite_view("composite", vec![("a".to_string(), 1.0)])
            .expect("registers");
        let before = ledger.computed_index("composite").expect("view").0;
        ledger
            .append(row("unrelated", 999.0, "r-3"))
            .expect("appends");
        let after = ledger.computed_index("composite").expect("view").0;
        assert!((before - after).abs() < 1e-9);
    }

    #[test]
    fn register_composite_view_replacing_an_existing_name_overwrites_its_definition() {
        let mut ledger = ScoringLedger::new();
        ledger.append(row("a", 10.0, "r-1")).expect("appends");
        ledger.append(row("b", 20.0, "r-2")).expect("appends");
        ledger
            .register_composite_view("composite", vec![("a".to_string(), 1.0)])
            .expect("registers");
        assert!((ledger.computed_index("composite").expect("view").0 - 10.0).abs() < 1e-9);
        ledger
            .register_composite_view("composite", vec![("b".to_string(), 1.0)])
            .expect("re-registers");
        assert!((ledger.computed_index("composite").expect("view").0 - 20.0).abs() < 1e-9);
    }

    #[test]
    fn register_composite_view_with_a_single_input_and_weight_one_equals_latest_value() {
        let mut ledger = ScoringLedger::new();
        ledger.append(row("solo", 7.0, "r-1")).expect("appends");
        ledger
            .register_composite_view("solo_view", vec![("solo".to_string(), 1.0)])
            .expect("registers");
        assert!((ledger.computed_index("solo_view").expect("view").0 - 7.0).abs() < 1e-9);
    }

    #[test]
    fn register_composite_view_supports_negative_weights() {
        let mut ledger = ScoringLedger::new();
        ledger.append(row("a", 10.0, "r-1")).expect("appends");
        ledger.append(row("b", 3.0, "r-2")).expect("appends");
        ledger
            .register_composite_view(
                "delta",
                vec![("a".to_string(), 1.0), ("b".to_string(), -1.0)],
            )
            .expect("registers");
        assert!((ledger.computed_index("delta").expect("view").0 - 7.0).abs() < 1e-9);
    }

    #[test]
    fn register_composite_view_with_three_inputs_sums_all_three() {
        let mut ledger = ScoringLedger::new();
        ledger.append(row("a", 1.0, "r-1")).expect("appends");
        ledger.append(row("b", 2.0, "r-2")).expect("appends");
        ledger.append(row("c", 3.0, "r-3")).expect("appends");
        ledger
            .register_composite_view(
                "sum3",
                vec![
                    ("a".to_string(), 1.0),
                    ("b".to_string(), 1.0),
                    ("c".to_string(), 1.0),
                ],
            )
            .expect("registers");
        assert!((ledger.computed_index("sum3").expect("view").0 - 6.0).abs() < 1e-9);
    }

    // ---- error Display -----------------------------------------------------

    #[test]
    fn blank_view_name_error_message_is_human_readable() {
        assert_eq!(
            ScoringError::BlankViewName.to_string(),
            "computed view name must not be blank"
        );
    }

    #[test]
    fn empty_view_error_message_names_the_view() {
        let err = ScoringError::EmptyView("myview".to_string());
        assert!(err.to_string().contains("myview"));
    }

    #[test]
    fn unknown_input_error_message_names_both_view_and_input() {
        let err = ScoringError::UnknownInput {
            view: "v".to_string(),
            input: "i".to_string(),
        };
        let msg = err.to_string();
        assert!(msg.contains('v'));
        assert!(msg.contains('i'));
    }

    #[test]
    fn errors_are_distinct_variants() {
        assert_ne!(ScoringError::BlankName, ScoringError::BlankFormula);
        assert_ne!(
            ScoringError::BlankViewName,
            ScoringError::EmptyView("x".to_string())
        );
    }

    // ---- ScoringLedger default / clone -----------------------------------

    #[test]
    fn default_ledger_is_empty() {
        let ledger = ScoringLedger::default();
        assert!(ledger.is_empty());
    }

    #[test]
    fn cloned_ledger_has_the_same_rows_and_views() {
        let mut ledger = ScoringLedger::new();
        ledger.append(row("x", 1.0, "r-1")).expect("appends");
        let cloned = ledger.clone();
        assert_eq!(cloned.rows(), ledger.rows());
        assert_eq!(
            cloned.computed_index("latest:x"),
            ledger.computed_index("latest:x")
        );
    }

    // ---- many appends / stress-lite ---------------------------------------

    #[test]
    fn many_appends_of_the_same_name_keep_mean_and_latest_consistent() {
        let mut ledger = ScoringLedger::new();
        for i in 1..=10u32 {
            ledger
                .append(row("m", f64::from(i), &format!("r-{i}")))
                .expect("appends");
        }
        assert_eq!(ledger.len(), 10);
        let (latest, _) = ledger.computed_index("latest:m").expect("view");
        assert!((latest - 10.0).abs() < 1e-9);
        let (mean, _) = ledger.computed_index("mean:m").expect("view");
        // mean of 1..=10 is 5.5
        assert!((mean - 5.5).abs() < 1e-9);
    }

    #[test]
    fn rows_backed_by_distinct_receipts_are_all_preserved() {
        let mut ledger = ScoringLedger::new();
        ledger.append(row("m", 1.0, "receipt-a")).expect("appends");
        ledger.append(row("m", 2.0, "receipt-b")).expect("appends");
        let receipts: Vec<&str> = ledger
            .rows()
            .iter()
            .map(|r| r.receipt_id.as_str())
            .collect();
        assert_eq!(receipts, vec!["receipt-a", "receipt-b"]);
    }

    #[test]
    fn append_with_zero_weight_composite_input_contributes_nothing() {
        let mut ledger = ScoringLedger::new();
        ledger.append(row("a", 1000.0, "r-1")).expect("appends");
        ledger.append(row("b", 5.0, "r-2")).expect("appends");
        ledger
            .register_composite_view(
                "only_b",
                vec![("a".to_string(), 0.0), ("b".to_string(), 1.0)],
            )
            .expect("registers");
        assert!((ledger.computed_index("only_b").expect("view").0 - 5.0).abs() < 1e-9);
    }

    #[test]
    fn a_row_can_carry_a_non_trivial_visible_formula_string() {
        let r = ScoringRow::new(
            "precision",
            0.8,
            "true_positive / (true_positive + false_positive)",
            rid("r-1"),
        )
        .expect("valid");
        assert_eq!(
            r.formula,
            "true_positive / (true_positive + false_positive)"
        );
    }

    #[test]
    fn debug_format_of_ledger_and_error_do_not_panic() {
        let ledger = ScoringLedger::new();
        assert!(format!("{ledger:?}").contains("ScoringLedger"));
        let err = ScoringError::BlankName;
        assert!(!format!("{err:?}").is_empty());
    }
}
