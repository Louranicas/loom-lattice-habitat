//! Command Glass — `fleet_vitals` (Bay 1): the 16-service dot row (the
//! proven habitat-plugin pattern) plus breaker triple plus worst-3
//! latencies, per `specs/TAB_TOPOLOGY_AND_GLASS.md` §5. Topic
//! `lattice://command/fleet_vitals`, cadence 5s (`DESIGN_P1.md` §1).

use crate::contract::{ContractError, ModuleContract};
use crate::modules::support::{
    build_frame, resolve_headline_color, suppress_alarms_when_stale, ModuleFrame,
};
use crate::renderkit::{ActionableRow, ActiveAlarm, Color, RenderError, Staleness};

/// Latency above this threshold (milliseconds) paints its row amber.
pub const LATENCY_WARN_MS: f64 = 500.0;
/// Latency above this threshold (milliseconds) paints its row red.
pub const LATENCY_CRIT_MS: f64 = 2000.0;
/// The number of worst-latency rows this module surfaces
/// (`specs/TAB_TOPOLOGY_AND_GLASS.md` §5: "worst-3 latencies").
pub const WORST_LATENCY_ROWS: usize = 3;

/// One service's up/down status in the dot row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceDot {
    /// The service's short name.
    pub name: String,
    /// `true` if the service's health probe reported reachable.
    pub up: bool,
}

impl ServiceDot {
    /// Builds a service dot entry.
    #[must_use]
    pub fn new(name: impl Into<String>, up: bool) -> Self {
        Self { name: name.into(), up }
    }
}

/// The three-state circuit-breaker census across all monitored services.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BreakerTriple {
    /// Count of breakers currently closed (normal).
    pub closed: u32,
    /// Count of breakers currently half-open (trial recovery).
    pub half_open: u32,
    /// Count of breakers currently open (tripped).
    pub open: u32,
}

/// One service's latency sample: its worst (p99) observed latency plus a
/// short recent series for the row's sparkline.
#[derive(Debug, Clone, PartialEq)]
pub struct LatencySample {
    /// The service's short name.
    pub service: String,
    /// The service's worst (p99) recent latency, in milliseconds.
    pub p99_ms: f64,
    /// A short recent-latency series (milliseconds), oldest first.
    pub recent_ms: Vec<f64>,
}

impl LatencySample {
    /// Builds a latency sample.
    #[must_use]
    pub fn new(service: impl Into<String>, p99_ms: f64, recent_ms: impl Into<Vec<f64>>) -> Self {
        Self {
            service: service.into(),
            p99_ms,
            recent_ms: recent_ms.into(),
        }
    }
}

/// The pure state `fleet_vitals` renders from. One topic, one staleness
/// class for the whole module (the one-helper-one-JSON law).
#[derive(Debug, Clone, PartialEq)]
pub struct FleetVitalsState {
    /// The full service dot-row roster.
    pub services: Vec<ServiceDot>,
    /// The lattice-wide breaker triple census.
    pub breaker: BreakerTriple,
    /// Candidate latency samples; `render` selects the worst
    /// [`WORST_LATENCY_ROWS`] by `p99_ms` descending.
    pub latencies: Vec<LatencySample>,
    /// This module's own topic-frame staleness.
    pub staleness: Staleness,
}

/// Loads this module's `module.toml` contract (embedded at compile time —
/// no runtime IO, per the crate's boundary law).
///
/// # Errors
///
/// Returns [`ContractError`] if the embedded `module.toml` text fails
/// validation — a defect in this crate, exercised by `contract_parses`
/// below, never a runtime condition.
pub fn contract() -> Result<ModuleContract, ContractError> {
    ModuleContract::from_toml_str(include_str!(
        "../../../modules-fixtures/command/fleet_vitals/module.toml"
    ))
}

/// Renders `state` against `contract` into a [`ModuleFrame`].
///
/// # Errors
///
/// See [`build_frame`].
pub fn render(contract: &ModuleContract, state: &FleetVitalsState) -> Result<ModuleFrame, RenderError> {
    let up = state.services.iter().filter(|s| s.up).count();
    let total = state.services.len();
    let any_down = up < total;

    let mut alarms = Vec::new();
    if any_down {
        alarms.push(ActiveAlarm::new("svc_down", format!("{up}/{total} up")));
    }
    if state.breaker.open > 0 {
        alarms.push(ActiveAlarm::new("breaker_open", format!("{} open", state.breaker.open)));
    }
    if state.breaker.half_open > 0 {
        alarms.push(ActiveAlarm::new(
            "breaker_half_open",
            format!("{} half-open", state.breaker.half_open),
        ));
    }
    let worst = worst_latencies(&state.latencies);
    if worst.iter().any(|sample| sample.p99_ms >= LATENCY_WARN_MS) {
        alarms.push(ActiveAlarm::new("latency_budget_exceeded", ""));
    }

    let headline = format!(
        "SVC {up}/{total} \u{25cf}  BRIDGES {}/{}/{}",
        state.breaker.closed, state.breaker.half_open, state.breaker.open
    );
    let computed_color = if any_down || state.breaker.open > 0 {
        Color::Red
    } else if state.breaker.half_open > 0 {
        Color::Amber
    } else {
        Color::DimWhite
    };
    let headline_color = resolve_headline_color(computed_color, state.staleness);

    let rows: Vec<ActionableRow> = worst
        .iter()
        .map(|sample| {
            let color = latency_row_color(sample.p99_ms);
            ActionableRow::new(
                sample.service.clone(),
                format!("{:.0}ms", sample.p99_ms),
                color,
                state.staleness,
            )
            .with_sparkline(sample.recent_ms.clone())
        })
        .collect();

    let alarms = suppress_alarms_when_stale(alarms, state.staleness);
    build_frame(contract, headline, headline_color, &rows, &alarms)
}

/// Colors a single latency row by its own magnitude against the fixed
/// warn/critical thresholds.
fn latency_row_color(p99_ms: f64) -> Color {
    if p99_ms >= LATENCY_CRIT_MS {
        Color::Red
    } else if p99_ms >= LATENCY_WARN_MS {
        Color::Amber
    } else {
        Color::DimWhite
    }
}

/// Selects the worst [`WORST_LATENCY_ROWS`] samples by descending `p99_ms`
/// (ties broken by ascending service name for determinism). Never panics on
/// non-finite samples: `partial_cmp` failures fall back to `Equal`.
fn worst_latencies(latencies: &[LatencySample]) -> Vec<LatencySample> {
    let mut sorted = latencies.to_vec();
    sorted.sort_by(|a, b| {
        b.p99_ms
            .partial_cmp(&a.p99_ms)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.service.cmp(&b.service))
    });
    sorted.truncate(WORST_LATENCY_ROWS);
    sorted
}

/// The healthy fixture: all services up, all breakers closed, latencies
/// well under budget.
#[must_use]
pub fn fixture_healthy() -> FleetVitalsState {
    FleetVitalsState {
        services: (1..=16).map(|n| ServiceDot::new(format!("svc-{n}"), true)).collect(),
        breaker: BreakerTriple {
            closed: 7,
            half_open: 0,
            open: 0,
        },
        latencies: vec![
            LatencySample::new("svc-1", 50.0, [40.0, 45.0, 50.0]),
            LatencySample::new("svc-2", 42.0, [40.0, 41.0, 42.0]),
            LatencySample::new("svc-3", 38.0, [35.0, 36.0, 38.0]),
        ],
        staleness: Staleness::Fresh,
    }
}

/// The degraded fixture: one service down and one latency over the warn
/// threshold — active alarms under the module's alarm budget.
#[must_use]
pub fn fixture_degraded() -> FleetVitalsState {
    let mut state = fixture_healthy();
    state.services[0].up = false;
    state.latencies[0] = LatencySample::new("svc-1", 750.0, [400.0, 600.0, 750.0]);
    state
}

/// The stale fixture: the module's own topic frame has aged past its
/// stale threshold — every row must render grey, and no alarms are
/// asserted (an unreachable topic's alarm evaluation is not trustworthy
/// either, mirroring the T1.2 `fixtures::stale` convention).
#[must_use]
pub fn fixture_stale() -> FleetVitalsState {
    let mut state = fixture_healthy();
    state.staleness = Staleness::Stale;
    state
}

/// The flood fixture: every registered alarm fires at once (4 active
/// against the 3-alarm budget), exercising alarm-budget collapse.
#[must_use]
pub fn fixture_flood() -> FleetVitalsState {
    FleetVitalsState {
        services: vec![ServiceDot::new("svc-1", false), ServiceDot::new("svc-2", true)],
        breaker: BreakerTriple {
            closed: 0,
            half_open: 1,
            open: 1,
        },
        latencies: vec![LatencySample::new("svc-1", 3000.0, [1000.0, 2000.0, 3000.0])],
        staleness: Staleness::Fresh,
    }
}

#[cfg(test)]
mod fixtures_tests {
    use super::{contract, fixture_degraded, fixture_flood, fixture_healthy, fixture_stale, render};
    use crate::contract::AlarmPriority;
    use crate::renderkit::Color;

    #[test]
    fn contract_parses_and_registers_four_alarms() {
        let contract = contract().expect("valid");
        assert_eq!(contract.alarm_count(), 4);
        assert_eq!(contract.topic(), "lattice://command/fleet_vitals");
    }

    #[test]
    fn healthy_fixture_renders_quiet_dark() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_healthy()).expect("valid");
        assert!(frame.is_quiet());
        assert_eq!(frame.headline, "SVC 16/16 \u{25cf}  BRIDGES 7/0/0");
        assert_eq!(frame.rows.len(), 3);
    }

    #[test]
    fn degraded_fixture_shows_svc_down_and_latency_alarm_but_stays_under_budget() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_degraded()).expect("valid");
        assert!(!frame.is_quiet());
        assert_eq!(frame.headline, "SVC 15/16 \u{25cf}  BRIDGES 7/0/0");
        assert_eq!(frame.headline_color, Color::Red);
        assert_eq!(frame.alarms.suppressed_count, 0);
        let ids: Vec<&str> = frame.alarms.shown.iter().map(|a| a.id.as_str()).collect();
        assert!(ids.contains(&"svc_down"));
        assert!(ids.contains(&"latency_budget_exceeded"));
    }

    #[test]
    fn stale_fixture_forces_every_row_and_headline_grey_never_green() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_stale()).expect("valid");
        assert_eq!(frame.headline_color, Color::Grey);
        assert!(frame.rows.iter().all(|row| row.color == Color::Grey));
        assert!(frame.rows.iter().all(|row| row.text.contains("\u{27e8}stale\u{27e9}")));
        assert!(frame.alarms.shown.is_empty());
    }

    #[test]
    fn flood_fixture_collapses_to_top_three_with_one_suppressed() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_flood()).expect("valid");
        assert_eq!(frame.alarms.shown.len(), 3);
        assert_eq!(frame.alarms.suppressed_count, 1);
        assert_eq!(frame.alarms.suppressed_note(), Some("+1 suppressed (receipted)".to_string()));
        assert_eq!(frame.alarms.shown[0].id, "svc_down");
        assert_eq!(frame.alarms.shown[0].priority, AlarmPriority::Critical);
    }

    #[test]
    fn worst_three_latencies_are_selected_by_descending_p99_and_capped_at_three() {
        let contract = contract().expect("valid");
        let mut state = fixture_healthy();
        state.latencies.push(super::LatencySample::new("svc-9", 999.0, [900.0, 950.0, 999.0]));
        let frame = render(&contract, &state).expect("valid");
        assert_eq!(frame.rows.len(), 3);
        assert!(frame.rows[0].text.contains("svc-9"));
    }
}
