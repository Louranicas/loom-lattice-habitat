//! Alarm-budget collapse (`DESIGN_P1.md` T1.2: "alarm-budget collapse →
//! top-3 + `+N suppressed (receipted)`"). Caps a module's active-alarm list
//! to the [`ALARM_BUDGET`] highest-priority alarms and folds the remainder
//! into a single suppressed-count note — the ISA-18.2 flood defense that
//! keeps a chattering module from drowning its own row budget.

use crate::contract::{AlarmPriority, ModuleContract};
use crate::renderkit::color::Color;
use crate::renderkit::error::RenderError;

/// The maximum number of individual alarms a module renders before
/// collapsing the remainder into a suppressed-count note.
pub const ALARM_BUDGET: usize = 3;

/// One currently-active alarm instance a module wants rendered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveAlarm {
    /// The alarm id, which MUST be registered in the module's
    /// [`ModuleContract`] (§ mandatory ISA-18.2 alarm table law).
    pub id: String,
    /// Free-text detail appended to the contract's canonical alarm
    /// message (may be empty).
    pub detail: String,
}

impl ActiveAlarm {
    /// Builds an active alarm reference by id, with optional free-text
    /// detail.
    #[must_use]
    pub fn new(id: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            detail: detail.into(),
        }
    }
}

/// One alarm resolved against its contract entry, ready to render.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedAlarm {
    /// The alarm id.
    pub id: String,
    /// The alarm's ISA-18.2 priority.
    pub priority: AlarmPriority,
    /// The resolved display message (contract message, optionally suffixed
    /// with the active instance's detail).
    pub message: String,
    /// The color this alarm's priority paints.
    pub color: Color,
}

/// The result of collapsing a module's active alarms against
/// [`ALARM_BUDGET`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlarmBudgetResult {
    /// The alarms actually rendered, highest priority first (ties broken
    /// by id for determinism), capped at [`ALARM_BUDGET`] entries.
    pub shown: Vec<RenderedAlarm>,
    /// How many active alarms were suppressed beyond the budget.
    pub suppressed_count: usize,
}

impl AlarmBudgetResult {
    /// Returns the `"+N suppressed (receipted)"` note, or `None` if
    /// nothing was suppressed.
    #[must_use]
    pub fn suppressed_note(&self) -> Option<String> {
        if self.suppressed_count == 0 {
            None
        } else {
            Some(format!("+{} suppressed (receipted)", self.suppressed_count))
        }
    }

    /// Returns `true` if every active alarm fit within the budget (no
    /// collapse occurred).
    #[must_use]
    pub fn is_collapsed(&self) -> bool {
        self.suppressed_count > 0
    }
}

/// Resolves `active` alarms against `contract`, sorts by descending
/// priority (ties broken by id, ascending, for determinism), and collapses
/// anything beyond [`ALARM_BUDGET`] into a suppressed count.
///
/// # Errors
///
/// Returns [`RenderError::UnregisteredAlarm`] if any `active` alarm's id is
/// not present in `contract`'s ISA-18.2 alarm table — an unregistered
/// alarm must never silently render.
pub fn collapse(
    contract: &ModuleContract,
    active: &[ActiveAlarm],
) -> Result<AlarmBudgetResult, RenderError> {
    let mut resolved = Vec::with_capacity(active.len());
    for alarm in active {
        let def = contract
            .alarm(&alarm.id)
            .ok_or_else(|| RenderError::UnregisteredAlarm(alarm.id.clone()))?;
        let message = if alarm.detail.is_empty() {
            def.message.clone()
        } else {
            format!("{} — {}", def.message, alarm.detail)
        };
        resolved.push(RenderedAlarm {
            id: alarm.id.clone(),
            priority: def.priority,
            message,
            color: Color::from_alarm_priority(def.priority),
        });
    }
    resolved.sort_by(|a, b| b.priority.cmp(&a.priority).then_with(|| a.id.cmp(&b.id)));
    let suppressed_count = resolved.len().saturating_sub(ALARM_BUDGET);
    resolved.truncate(ALARM_BUDGET);
    Ok(AlarmBudgetResult {
        shown: resolved,
        suppressed_count,
    })
}

#[cfg(test)]
mod tests {
    use super::{collapse, ActiveAlarm, ALARM_BUDGET};
    use crate::contract::{AlarmDef, AlarmPriority, ModuleContract};
    use crate::renderkit::color::Color;

    fn test_contract() -> ModuleContract {
        ModuleContract::new(
            "budget-test",
            "Budget Test",
            "lattice://budget-test",
            vec![
                AlarmDef {
                    id: "crit1".to_string(),
                    priority: AlarmPriority::Critical,
                    message: "critical one".to_string(),
                },
                AlarmDef {
                    id: "crit2".to_string(),
                    priority: AlarmPriority::Critical,
                    message: "critical two".to_string(),
                },
                AlarmDef {
                    id: "high1".to_string(),
                    priority: AlarmPriority::High,
                    message: "high one".to_string(),
                },
                AlarmDef {
                    id: "med1".to_string(),
                    priority: AlarmPriority::Medium,
                    message: "medium one".to_string(),
                },
                AlarmDef {
                    id: "low1".to_string(),
                    priority: AlarmPriority::Low,
                    message: "low one".to_string(),
                },
                AlarmDef {
                    id: "jour1".to_string(),
                    priority: AlarmPriority::Journal,
                    message: "journal one".to_string(),
                },
            ],
        )
        .expect("valid contract")
    }

    #[test]
    fn empty_active_list_renders_nothing_and_nothing_suppressed() {
        let contract = test_contract();
        let result = collapse(&contract, &[]).expect("valid");
        assert!(result.shown.is_empty());
        assert_eq!(result.suppressed_count, 0);
        assert!(result.suppressed_note().is_none());
        assert!(!result.is_collapsed());
    }

    #[test]
    fn single_alarm_under_budget_renders_without_suppression() {
        let contract = test_contract();
        let active = vec![ActiveAlarm::new("high1", "")];
        let result = collapse(&contract, &active).expect("valid");
        assert_eq!(result.shown.len(), 1);
        assert_eq!(result.shown[0].id, "high1");
        assert_eq!(result.shown[0].priority, AlarmPriority::High);
        assert_eq!(result.shown[0].message, "high one");
        assert_eq!(result.shown[0].color, Color::Red);
        assert_eq!(result.suppressed_count, 0);
    }

    #[test]
    fn detail_is_appended_to_the_contract_message() {
        let contract = test_contract();
        let active = vec![ActiveAlarm::new("high1", "seat-3")];
        let result = collapse(&contract, &active).expect("valid");
        assert_eq!(result.shown[0].message, "high one — seat-3");
    }

    #[test]
    fn unregistered_alarm_id_is_refused() {
        let contract = test_contract();
        let active = vec![ActiveAlarm::new("ghost", "")];
        let err = collapse(&contract, &active).expect_err("must refuse");
        assert!(matches!(err, crate::renderkit::error::RenderError::UnregisteredAlarm(id) if id == "ghost"));
    }

    #[test]
    fn one_unregistered_alarm_among_valid_ones_still_refuses_the_whole_batch() {
        let contract = test_contract();
        let active = vec![ActiveAlarm::new("high1", ""), ActiveAlarm::new("ghost", "")];
        assert!(collapse(&contract, &active).is_err());
    }

    #[test]
    fn exactly_budget_count_renders_all_with_no_suppression() {
        let contract = test_contract();
        let active = vec![
            ActiveAlarm::new("crit1", ""),
            ActiveAlarm::new("high1", ""),
            ActiveAlarm::new("med1", ""),
        ];
        assert_eq!(active.len(), ALARM_BUDGET);
        let result = collapse(&contract, &active).expect("valid");
        assert_eq!(result.shown.len(), ALARM_BUDGET);
        assert_eq!(result.suppressed_count, 0);
    }

    #[test]
    fn over_budget_collapses_to_top_three_plus_suppressed_note() {
        let contract = test_contract();
        let active = vec![
            ActiveAlarm::new("jour1", ""),
            ActiveAlarm::new("low1", ""),
            ActiveAlarm::new("med1", ""),
            ActiveAlarm::new("high1", ""),
            ActiveAlarm::new("crit1", ""),
            ActiveAlarm::new("crit2", ""),
        ];
        let result = collapse(&contract, &active).expect("valid");
        assert_eq!(result.shown.len(), ALARM_BUDGET);
        assert_eq!(result.suppressed_count, 3);
        assert_eq!(result.suppressed_note(), Some("+3 suppressed (receipted)".to_string()));
        assert!(result.is_collapsed());
    }

    #[test]
    fn collapse_keeps_the_highest_priority_alarms() {
        let contract = test_contract();
        let active = vec![
            ActiveAlarm::new("jour1", ""),
            ActiveAlarm::new("low1", ""),
            ActiveAlarm::new("med1", ""),
            ActiveAlarm::new("high1", ""),
            ActiveAlarm::new("crit1", ""),
            ActiveAlarm::new("crit2", ""),
        ];
        let result = collapse(&contract, &active).expect("valid");
        let shown_ids: Vec<&str> = result.shown.iter().map(|a| a.id.as_str()).collect();
        assert_eq!(shown_ids, vec!["crit1", "crit2", "high1"]);
    }

    #[test]
    fn ties_are_broken_by_ascending_id_for_determinism() {
        let contract = test_contract();
        let active = vec![ActiveAlarm::new("crit2", ""), ActiveAlarm::new("crit1", "")];
        let result = collapse(&contract, &active).expect("valid");
        assert_eq!(result.shown[0].id, "crit1");
        assert_eq!(result.shown[1].id, "crit2");
    }

    #[test]
    fn shown_alarms_are_sorted_strictly_by_descending_priority() {
        let contract = test_contract();
        let active = vec![
            ActiveAlarm::new("low1", ""),
            ActiveAlarm::new("crit1", ""),
            ActiveAlarm::new("med1", ""),
        ];
        let result = collapse(&contract, &active).expect("valid");
        let priorities: Vec<AlarmPriority> = result.shown.iter().map(|a| a.priority).collect();
        assert_eq!(
            priorities,
            vec![AlarmPriority::Critical, AlarmPriority::Medium, AlarmPriority::Low]
        );
    }

    #[test]
    fn journal_priority_active_alarm_renders_dim_white() {
        let contract = test_contract();
        let active = vec![ActiveAlarm::new("jour1", "")];
        let result = collapse(&contract, &active).expect("valid");
        assert_eq!(result.shown[0].color, Color::DimWhite);
    }

    #[test]
    fn suppressed_note_wording_matches_the_spec_literal_format() {
        let contract = test_contract();
        let active = vec![
            ActiveAlarm::new("crit1", ""),
            ActiveAlarm::new("crit2", ""),
            ActiveAlarm::new("high1", ""),
            ActiveAlarm::new("med1", ""),
        ];
        let result = collapse(&contract, &active).expect("valid");
        assert_eq!(result.suppressed_note().expect("some"), "+1 suppressed (receipted)");
    }

    #[test]
    fn repeated_active_alarm_ids_are_each_rendered_independently() {
        // A module may legitimately fire the same alarm id twice for two
        // different seats/targets; the budget collapse doesn't dedupe by
        // id, only caps the total count.
        let contract = test_contract();
        let active = vec![
            ActiveAlarm::new("high1", "seat-1"),
            ActiveAlarm::new("high1", "seat-2"),
        ];
        let result = collapse(&contract, &active).expect("valid");
        assert_eq!(result.shown.len(), 2);
    }

    #[test]
    fn active_alarm_new_stores_id_and_detail() {
        let alarm = ActiveAlarm::new("x", "y");
        assert_eq!(alarm.id, "x");
        assert_eq!(alarm.detail, "y");
    }
}
