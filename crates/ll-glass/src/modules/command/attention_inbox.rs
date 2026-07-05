//! Command Glass — `attention_inbox` (Bay 1): the top-5 attention items
//! lattice-wide, priority-sorted (`⛔✋◐`), per
//! `specs/TAB_TOPOLOGY_AND_GLASS.md` §5. Topic
//! `lattice://command/attention_inbox`, cadence 2s (`DESIGN_P1.md` §1).
//!
//! Single-key drill/ack row actions (`d`/`a`) are reserved per
//! `DESIGN_P1.md` §4 ("Navigator row actions... P1 renders as disabled
//! stubs; key table reserved now") — this module renders the row content
//! only; the action keys land with the daemon's dispatch engine (P2/P3).

use crate::contract::{ContractError, ModuleContract};
use crate::modules::support::{
    build_frame, resolve_headline_color, suppress_alarms_when_stale, AttentionClass, ModuleFrame,
};
use crate::renderkit::{ActionableRow, ActiveAlarm, Color, RenderError, Staleness};

/// The number of attention items this module surfaces
/// (`specs/TAB_TOPOLOGY_AND_GLASS.md` §5: "top-5 attention items").
pub const TOP_ATTENTION_ROWS: usize = 5;

/// One lattice-wide attention item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttentionItem {
    /// A short human-readable label (e.g. the loom/task name).
    pub label: String,
    /// The item's attention class.
    pub class: AttentionClass,
    /// The item's age, in milliseconds.
    pub age_ms: u64,
}

impl AttentionItem {
    /// Builds an attention item.
    #[must_use]
    pub fn new(label: impl Into<String>, class: AttentionClass, age_ms: u64) -> Self {
        Self {
            label: label.into(),
            class,
            age_ms,
        }
    }
}

/// The pure state `attention_inbox` renders from. `items` is the full
/// lattice-wide candidate set; `render` selects the top
/// [`TOP_ATTENTION_ROWS`] by descending severity (ties broken by descending
/// age — the oldest item of equal severity is shown first).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttentionInboxState {
    /// The full lattice-wide attention-item candidate set.
    pub items: Vec<AttentionItem>,
    /// This module's own topic-frame staleness.
    pub staleness: Staleness,
}

/// Loads this module's `module.toml` contract (embedded at compile time).
///
/// # Errors
///
/// Returns [`ContractError`] if the embedded `module.toml` text fails
/// validation — a defect in this crate, never a runtime condition.
pub fn contract() -> Result<ModuleContract, ContractError> {
    ModuleContract::from_toml_str(include_str!(
        "../../../modules-fixtures/command/attention_inbox/module.toml"
    ))
}

/// Renders `state` against `contract` into a [`ModuleFrame`].
///
/// # Errors
///
/// See [`build_frame`].
pub fn render(
    contract: &ModuleContract,
    state: &AttentionInboxState,
) -> Result<ModuleFrame, RenderError> {
    let any_blocked = state.items.iter().any(|i| i.class == AttentionClass::Blocked);
    let any_needs_human = state.items.iter().any(|i| i.class == AttentionClass::NeedsHuman);
    let any_done_unseen = state.items.iter().any(|i| i.class == AttentionClass::DoneUnseen);

    let mut alarms = Vec::new();
    if any_blocked {
        alarms.push(ActiveAlarm::new("item_blocked", ""));
    }
    if any_needs_human {
        alarms.push(ActiveAlarm::new("item_needs_human", ""));
    }
    if state.items.len() > TOP_ATTENTION_ROWS {
        alarms.push(ActiveAlarm::new(
            "attention_inbox_overflow",
            format!("{} items", state.items.len()),
        ));
    }
    if any_done_unseen {
        alarms.push(ActiveAlarm::new("item_done_unseen", ""));
    }

    let total = state.items.len();
    let shown = total.min(TOP_ATTENTION_ROWS);
    let headline = format!("INBOX {total} items (top {shown})");
    let computed_color = if any_blocked {
        Color::Red
    } else if any_needs_human {
        Color::Amber
    } else if any_done_unseen {
        Color::Cyan
    } else {
        Color::DimWhite
    };
    let headline_color = resolve_headline_color(computed_color, state.staleness);

    let mut sorted = state.items.clone();
    sorted.sort_by(|a, b| b.class.cmp(&a.class).then_with(|| b.age_ms.cmp(&a.age_ms)));
    let rows: Vec<ActionableRow> = sorted
        .iter()
        .take(TOP_ATTENTION_ROWS)
        .map(|item| {
            ActionableRow::new(
                format!("{} {}", item.class.glyph(), item.label),
                format!("{}ms", item.age_ms),
                item.class.color(),
                state.staleness,
            )
        })
        .collect();

    let alarms = suppress_alarms_when_stale(alarms, state.staleness);
    build_frame(contract, headline, headline_color, &rows, &alarms)
}

/// The healthy fixture: no attention items — the quiet-dark inbox.
#[must_use]
pub fn fixture_healthy() -> AttentionInboxState {
    AttentionInboxState {
        items: Vec::new(),
        staleness: Staleness::Fresh,
    }
}

/// The degraded fixture: one needs-human item and one done-unseen item —
/// under the alarm budget.
#[must_use]
pub fn fixture_degraded() -> AttentionInboxState {
    AttentionInboxState {
        items: vec![
            AttentionItem::new("loom-seam-witness", AttentionClass::NeedsHuman, 30_000),
            AttentionItem::new("loom-ship", AttentionClass::DoneUnseen, 5_000),
        ],
        staleness: Staleness::Fresh,
    }
}

/// The stale fixture: this module's own topic frame has aged past its
/// stale threshold.
#[must_use]
pub fn fixture_stale() -> AttentionInboxState {
    let mut state = fixture_degraded();
    state.staleness = Staleness::Stale;
    state
}

/// The flood fixture: six items (over the top-5 cap, tripping the overflow
/// alarm) spanning every class, alongside a blocked item — all four
/// registered alarms fire at once.
#[must_use]
pub fn fixture_flood() -> AttentionInboxState {
    AttentionInboxState {
        items: vec![
            AttentionItem::new("a", AttentionClass::Blocked, 1_000),
            AttentionItem::new("b", AttentionClass::Blocked, 2_000),
            AttentionItem::new("c", AttentionClass::NeedsHuman, 3_000),
            AttentionItem::new("d", AttentionClass::NeedsHuman, 4_000),
            AttentionItem::new("e", AttentionClass::DoneUnseen, 5_000),
            AttentionItem::new("f", AttentionClass::DoneUnseen, 6_000),
        ],
        staleness: Staleness::Fresh,
    }
}

#[cfg(test)]
mod fixtures_tests {
    use super::{
        contract, fixture_degraded, fixture_flood, fixture_healthy, fixture_stale, render,
        AttentionItem, TOP_ATTENTION_ROWS,
    };
    use crate::contract::AlarmPriority;
    use crate::modules::support::AttentionClass;
    use crate::renderkit::Color;

    #[test]
    fn contract_registers_four_alarms_on_the_right_topic() {
        let contract = contract().expect("valid");
        assert_eq!(contract.alarm_count(), 4);
        assert_eq!(contract.topic(), "lattice://command/attention_inbox");
    }

    #[test]
    fn healthy_fixture_renders_quiet_dark_with_no_rows() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_healthy()).expect("valid");
        assert!(frame.is_quiet());
        assert!(frame.rows.is_empty());
        assert_eq!(frame.headline, "INBOX 0 items (top 0)");
    }

    #[test]
    fn degraded_fixture_fires_needs_human_and_done_unseen_under_budget() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_degraded()).expect("valid");
        assert_eq!(frame.alarms.suppressed_count, 0);
        let ids: Vec<&str> = frame.alarms.shown.iter().map(|a| a.id.as_str()).collect();
        assert!(ids.contains(&"item_needs_human"));
        assert!(ids.contains(&"item_done_unseen"));
        assert_eq!(frame.headline_color, Color::Amber);
    }

    #[test]
    fn stale_fixture_forces_grey_never_green_and_drops_alarms() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_stale()).expect("valid");
        assert_eq!(frame.headline_color, Color::Grey);
        assert!(frame.rows.iter().all(|row| row.color == Color::Grey));
        assert!(frame.alarms.shown.is_empty());
    }

    #[test]
    fn flood_fixture_collapses_to_top_three_with_one_suppressed() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_flood()).expect("valid");
        assert_eq!(frame.alarms.shown.len(), 3);
        assert_eq!(frame.alarms.suppressed_count, 1);
        assert_eq!(frame.alarms.shown[0].id, "item_blocked");
        assert_eq!(frame.alarms.shown[0].priority, AlarmPriority::Critical);
    }

    #[test]
    fn rows_are_capped_at_five_and_blocked_items_sort_first() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_flood()).expect("valid");
        assert_eq!(frame.rows.len(), TOP_ATTENTION_ROWS);
        assert!(frame.rows[0].text.contains('\u{26d4}'));
    }

    #[test]
    fn ties_within_a_class_break_by_oldest_first() {
        let contract = contract().expect("valid");
        let state = super::AttentionInboxState {
            items: vec![
                AttentionItem::new("young", AttentionClass::Blocked, 100),
                AttentionItem::new("old", AttentionClass::Blocked, 9_000),
            ],
            staleness: crate::renderkit::Staleness::Fresh,
        };
        let frame = render(&contract, &state).expect("valid");
        assert!(frame.rows[0].text.contains("old"));
    }
}
