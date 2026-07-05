//! Command Glass — `token_burn` (Bay 1): per-wing token-spend sparkline
//! plus budget remaining, per `specs/TAB_TOPOLOGY_AND_GLASS.md` §5. Topic
//! `lattice://command/token_burn`, cadence 30s (`DESIGN_P1.md` §1).
//!
//! # Honest-degraded at P1
//!
//! `DESIGN_P1.md` §1 records that `token_burn` "has no live P1 source" —
//! its daemon-side producer ships an honest-degraded frame until a P2+
//! spend engine lands. [`TokenBurnState::has_live_source`] carries that
//! signal through to this module: when `false`, the module never
//! fabricates a spend number, it renders an explicit "no data source" note
//! in [`crate::renderkit::color::Color::Cyan`] (informational, unreceipted
//! — never green, per the habitat's "no green without receipt" law).

use crate::contract::{ContractError, ModuleContract};
use crate::modules::support::{
    build_frame, resolve_headline_color, suppress_alarms_when_stale, ModuleFrame,
};
use crate::renderkit::{ActionableRow, ActiveAlarm, Color, RenderError, Staleness};

/// Budget-remaining percentage at or below which a wing is exhausted.
pub const BUDGET_EXHAUSTED_PCT: f64 = 0.0;
/// Budget-remaining percentage below which a wing is flagged low.
pub const BUDGET_LOW_PCT: f64 = 20.0;
/// A spend spike is flagged when the latest sample exceeds this multiple of
/// the series' own mean of the preceding samples.
pub const SPEND_SPIKE_MULTIPLIER: f64 = 2.0;

/// One wing's token-spend series and remaining budget.
#[derive(Debug, Clone, PartialEq)]
pub struct WingSpend {
    /// The wing's name (e.g. `"Fleet-ALPHA"`).
    pub name: String,
    /// A short recent-spend series (tokens/interval), oldest first.
    pub spend_series: Vec<f64>,
    /// The wing's remaining token budget, as a percentage (0.0-100.0).
    pub budget_remaining_pct: f64,
}

impl WingSpend {
    /// Builds a wing-spend entry.
    #[must_use]
    pub fn new(
        name: impl Into<String>,
        spend_series: impl Into<Vec<f64>>,
        budget_remaining_pct: f64,
    ) -> Self {
        Self {
            name: name.into(),
            spend_series: spend_series.into(),
            budget_remaining_pct,
        }
    }

    /// Returns `true` if the latest sample spikes over
    /// [`SPEND_SPIKE_MULTIPLIER`] times the mean of the preceding samples.
    /// Requires at least 2 samples; never panics on an empty or singleton
    /// series (`fold`/`.get` are used throughout, no indexing). The
    /// `preceding.len()` widening below is exact in practice (a wing's
    /// short recent-spend series never approaches 2^52 samples).
    #[must_use]
    #[allow(clippy::cast_precision_loss)]
    fn spend_spiked(&self) -> bool {
        let Some((latest, preceding)) = self.spend_series.split_last() else {
            return false;
        };
        if preceding.is_empty() {
            return false;
        }
        let sum: f64 = preceding.iter().sum();
        let mean = sum / preceding.len() as f64;
        mean > f64::EPSILON && *latest > mean * SPEND_SPIKE_MULTIPLIER
    }
}

/// The pure state `token_burn` renders from.
#[derive(Debug, Clone, PartialEq)]
pub struct TokenBurnState {
    /// Per-wing spend entries (may be empty when there is nothing to show
    /// yet, honestly, rather than fabricated).
    pub wings: Vec<WingSpend>,
    /// `false` at P1 (no live producer wired yet) — an honest-degraded
    /// signal distinct from staleness: the daemon has never had a source to
    /// begin with, as opposed to a source that stopped pushing.
    pub has_live_source: bool,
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
        "../../../modules-fixtures/command/token_burn/module.toml"
    ))
}

/// Renders `state` against `contract` into a [`ModuleFrame`].
///
/// # Errors
///
/// See [`build_frame`].
pub fn render(contract: &ModuleContract, state: &TokenBurnState) -> Result<ModuleFrame, RenderError> {
    let any_exhausted = state.wings.iter().any(|w| w.budget_remaining_pct <= BUDGET_EXHAUSTED_PCT);
    // A wing counts as "low" only on its own terms (strictly above the
    // exhausted floor, strictly below the low ceiling) — independent of
    // whether some *other* wing happens to be fully exhausted, so a wing
    // that is merely low and a different wing that is fully exhausted can
    // both be honestly reported in the same frame.
    let any_low = state
        .wings
        .iter()
        .any(|w| w.budget_remaining_pct > BUDGET_EXHAUSTED_PCT && w.budget_remaining_pct < BUDGET_LOW_PCT);
    let any_spike = state.wings.iter().any(WingSpend::spend_spiked);

    let mut alarms = Vec::new();
    if any_exhausted {
        alarms.push(ActiveAlarm::new("budget_exhausted", ""));
    }
    if any_spike {
        alarms.push(ActiveAlarm::new("spend_spike", ""));
    }
    if any_low {
        alarms.push(ActiveAlarm::new("budget_low", ""));
    }
    if !state.has_live_source {
        alarms.push(ActiveAlarm::new("no_data_source", ""));
    }

    let (headline, computed_color) = if state.has_live_source {
        let text = format!("BURN {} wings tracked", state.wings.len());
        let color = if any_exhausted {
            Color::Red
        } else if any_low {
            Color::Amber
        } else {
            Color::DimWhite
        };
        (text, color)
    } else {
        ("no data source (P1 honest-degraded stub)".to_string(), Color::Cyan)
    };
    let headline_color = resolve_headline_color(computed_color, state.staleness);

    let rows: Vec<ActionableRow> = state
        .wings
        .iter()
        .map(|wing| {
            let color = if wing.budget_remaining_pct <= BUDGET_EXHAUSTED_PCT {
                Color::Red
            } else if wing.budget_remaining_pct < BUDGET_LOW_PCT {
                Color::Amber
            } else {
                Color::DimWhite
            };
            ActionableRow::new(
                wing.name.clone(),
                format!("{:.0}% left", wing.budget_remaining_pct),
                color,
                state.staleness,
            )
            .with_sparkline(wing.spend_series.clone())
        })
        .collect();

    let alarms = suppress_alarms_when_stale(alarms, state.staleness);
    build_frame(contract, headline, headline_color, &rows, &alarms)
}

/// The healthy fixture: the honest P1 default — no live source, no
/// fabricated wings.
#[must_use]
pub fn fixture_healthy() -> TokenBurnState {
    TokenBurnState {
        wings: Vec::new(),
        has_live_source: false,
        staleness: Staleness::Fresh,
    }
}

/// The degraded fixture: a live source with one wing running low on
/// budget — under the alarm budget.
#[must_use]
pub fn fixture_degraded() -> TokenBurnState {
    TokenBurnState {
        wings: vec![
            WingSpend::new("Fleet-ALPHA", [10.0, 12.0, 11.0], 15.0),
            WingSpend::new("Fleet-BETA", [8.0, 9.0, 8.5], 60.0),
        ],
        has_live_source: true,
        staleness: Staleness::Fresh,
    }
}

/// The stale fixture: this module's own topic frame has aged past its
/// stale threshold.
#[must_use]
pub fn fixture_stale() -> TokenBurnState {
    let mut state = fixture_degraded();
    state.staleness = Staleness::Stale;
    state
}

/// The flood fixture: all four registered alarms fire at once — one wing
/// exhausted and spiking, a *different* wing merely low (each judged on its
/// own terms, independent of the other), plus the honest "no live source"
/// journal note fires simultaneously (a cached/demo view rendered while the
/// daemon-side producer is not yet wired, still zero fabrication since the
/// numbers here are the fixture's own explicit test data, not a runtime
/// invention).
#[must_use]
pub fn fixture_flood() -> TokenBurnState {
    TokenBurnState {
        wings: vec![
            WingSpend::new("Fleet-GAMMA", [5.0, 6.0, 40.0], 0.0),
            WingSpend::new("Fleet-DELTA", [10.0, 10.0, 10.0], 15.0),
        ],
        has_live_source: false,
        staleness: Staleness::Fresh,
    }
}

#[cfg(test)]
mod fixtures_tests {
    use super::{contract, fixture_degraded, fixture_flood, fixture_healthy, fixture_stale, render};
    use crate::contract::AlarmPriority;
    use crate::renderkit::Color;

    #[test]
    fn contract_registers_four_alarms_on_the_right_topic() {
        let contract = contract().expect("valid");
        assert_eq!(contract.alarm_count(), 4);
        assert_eq!(contract.topic(), "lattice://command/token_burn");
    }

    #[test]
    fn healthy_fixture_is_honest_degraded_never_fabricates_wings() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_healthy()).expect("valid");
        assert!(frame.rows.is_empty());
        assert_eq!(frame.headline_color, Color::Cyan);
        assert!(frame.headline.contains("no data source"));
        let ids: Vec<&str> = frame.alarms.shown.iter().map(|a| a.id.as_str()).collect();
        assert_eq!(ids, vec!["no_data_source"]);
    }

    #[test]
    fn honest_degraded_healthy_fixture_is_informational_never_alarming() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_healthy()).expect("valid");
        // Cyan is deliberately not quiet-dark (it is an honest "no data yet"
        // signal, not invisible) but it must never rise to an alarm color.
        assert!(!frame.has_attention(), "honest-degraded must render informational, never alarming");
    }

    #[test]
    fn degraded_fixture_fires_budget_low_under_budget_with_live_source() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_degraded()).expect("valid");
        assert_eq!(frame.alarms.suppressed_count, 0);
        let ids: Vec<&str> = frame.alarms.shown.iter().map(|a| a.id.as_str()).collect();
        assert!(ids.contains(&"budget_low"));
        assert!(!ids.contains(&"no_data_source"));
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
        assert_eq!(frame.alarms.shown[0].id, "budget_exhausted");
        assert_eq!(frame.alarms.shown[0].priority, AlarmPriority::Critical);
    }

    #[test]
    fn spend_spike_requires_at_least_two_samples_and_never_panics_on_short_series() {
        let short = super::WingSpend::new("solo", [42.0], 50.0);
        assert!(!short.spend_spiked());
        let empty = super::WingSpend::new("none", [], 50.0);
        assert!(!empty.spend_spiked());
    }
}
