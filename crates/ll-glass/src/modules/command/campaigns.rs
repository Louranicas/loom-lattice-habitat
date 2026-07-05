//! Command Glass — `campaigns` (Bay 1): active campaigns/leases (read from
//! atuin KV, **read-never-write**), arming-key states (violet when armed),
//! and the hopf fiber head, per `specs/TAB_TOPOLOGY_AND_GLASS.md` §5. Topic
//! `lattice://command/campaigns`, cadence 10s (`DESIGN_P1.md` §1).
//!
//! # KV read-only law
//!
//! Per `DESIGN_P1.md` §1 ("`campaigns` reads KV read-never-write"), this
//! module only ever renders campaign/lease/arming-key state; it has no
//! write path of its own — the daemon-side producer for this topic is the
//! only place a KV read happens at all, and even that read is read-only.

use crate::contract::{ContractError, ModuleContract};
use crate::modules::support::{
    build_frame, resolve_headline_color, suppress_alarms_when_stale, ModuleFrame,
};
use crate::renderkit::{ActionableRow, ActiveAlarm, Color, RenderError, Staleness};

/// One active (or recently active) campaign/lease entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CampaignEntry {
    /// The campaign's stable name/slug.
    pub name: String,
    /// `true` if the campaign is currently active.
    pub active: bool,
    /// `true` if the campaign's lease has no active fiber behind it.
    pub orphaned: bool,
}

impl CampaignEntry {
    /// Builds a campaign entry.
    #[must_use]
    pub fn new(name: impl Into<String>, active: bool, orphaned: bool) -> Self {
        Self {
            name: name.into(),
            active,
            orphaned,
        }
    }
}

/// One arming-key's state (a Luke-authorized one-way door,
/// `specs/TAB_TOPOLOGY_AND_GLASS.md` §3: "violet/armed/one-way-door").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArmingKeyEntry {
    /// The arming key's name.
    pub name: String,
    /// `true` if the key is currently armed.
    pub armed: bool,
}

impl ArmingKeyEntry {
    /// Builds an arming-key entry.
    #[must_use]
    pub fn new(name: impl Into<String>, armed: bool) -> Self {
        Self { name: name.into(), armed }
    }
}

/// The pure state `campaigns` renders from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CampaignsState {
    /// Active campaigns/leases.
    pub campaigns: Vec<CampaignEntry>,
    /// Arming-key states.
    pub arming_keys: Vec<ArmingKeyEntry>,
    /// The lattice's current hopf fiber head, if known.
    pub hopf_head: Option<String>,
    /// `true` if two campaigns claim overlapping leases.
    pub lease_conflict: bool,
    /// `true` if an active campaign's fiber head has not advanced.
    pub campaign_stale: bool,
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
        "../../../modules-fixtures/command/campaigns/module.toml"
    ))
}

/// Renders `state` against `contract` into a [`ModuleFrame`].
///
/// # Errors
///
/// See [`build_frame`].
pub fn render(contract: &ModuleContract, state: &CampaignsState) -> Result<ModuleFrame, RenderError> {
    let any_orphaned = state.campaigns.iter().any(|c| c.orphaned);
    let any_armed = state.arming_keys.iter().any(|k| k.armed);

    let mut alarms = Vec::new();
    if any_orphaned {
        alarms.push(ActiveAlarm::new("campaign_orphaned", ""));
    }
    if state.lease_conflict {
        alarms.push(ActiveAlarm::new("lease_conflict", ""));
    }
    if state.campaign_stale {
        alarms.push(ActiveAlarm::new("campaign_stale", ""));
    }
    if any_armed {
        alarms.push(ActiveAlarm::new("arming_key_armed", ""));
    }

    let head_text = state.hopf_head.as_deref().unwrap_or("none");
    let headline = format!("HOPF {head_text}");
    let computed_color = if any_orphaned || state.lease_conflict {
        Color::Red
    } else if state.campaign_stale {
        Color::Amber
    } else {
        Color::DimWhite
    };
    let headline_color = resolve_headline_color(computed_color, state.staleness);

    let mut rows: Vec<ActionableRow> = state
        .campaigns
        .iter()
        .map(|c| {
            let value = if c.orphaned {
                "orphaned lease".to_string()
            } else if c.active {
                "active".to_string()
            } else {
                "idle".to_string()
            };
            let color = if c.orphaned {
                Color::Red
            } else if c.active {
                Color::DimWhite
            } else {
                Color::Grey
            };
            ActionableRow::new(c.name.clone(), value, color, state.staleness)
        })
        .collect();
    rows.extend(state.arming_keys.iter().map(|key| {
        let value = if key.armed { "ARMED" } else { "unset" };
        let color = if key.armed { Color::Violet } else { Color::DimWhite };
        ActionableRow::new(key.name.clone(), value, color, state.staleness)
    }));

    let alarms = suppress_alarms_when_stale(alarms, state.staleness);
    build_frame(contract, headline, headline_color, &rows, &alarms)
}

/// The healthy fixture: one active campaign, no arming keys armed.
#[must_use]
pub fn fixture_healthy() -> CampaignsState {
    CampaignsState {
        campaigns: vec![CampaignEntry::new("nexus-wave-b", true, false)],
        arming_keys: vec![ArmingKeyEntry::new("factory.authorize.loom-ship", false)],
        hopf_head: Some("hopf.nexus-wave-b".to_string()),
        lease_conflict: false,
        campaign_stale: false,
        staleness: Staleness::Fresh,
    }
}

/// The degraded fixture: the campaign's fiber head has stalled and one
/// arming key is armed (violet, one-way-door) — under the alarm budget.
#[must_use]
pub fn fixture_degraded() -> CampaignsState {
    CampaignsState {
        campaigns: vec![CampaignEntry::new("nexus-wave-b", true, false)],
        arming_keys: vec![ArmingKeyEntry::new("factory.authorize.loom-ship", true)],
        hopf_head: Some("hopf.nexus-wave-b".to_string()),
        lease_conflict: false,
        campaign_stale: true,
        staleness: Staleness::Fresh,
    }
}

/// The stale fixture: this module's own topic frame has aged past its
/// stale threshold.
#[must_use]
pub fn fixture_stale() -> CampaignsState {
    let mut state = fixture_healthy();
    state.staleness = Staleness::Stale;
    state
}

/// The flood fixture: all four registered alarms fire at once.
#[must_use]
pub fn fixture_flood() -> CampaignsState {
    CampaignsState {
        campaigns: vec![
            CampaignEntry::new("nexus-wave-b", true, true),
            CampaignEntry::new("loom-ship", true, false),
        ],
        arming_keys: vec![ArmingKeyEntry::new("factory.authorize.loom-ship", true)],
        hopf_head: Some("hopf.nexus-wave-b".to_string()),
        lease_conflict: true,
        campaign_stale: true,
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
        assert_eq!(contract.topic(), "lattice://command/campaigns");
    }

    #[test]
    fn healthy_fixture_renders_quiet_dark() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_healthy()).expect("valid");
        assert!(frame.is_quiet());
        assert_eq!(frame.headline, "HOPF hopf.nexus-wave-b");
    }

    #[test]
    fn armed_key_row_paints_violet_even_though_alarm_is_journal_priority() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_degraded()).expect("valid");
        let armed_row = frame
            .rows
            .iter()
            .find(|row| row.text.contains("ARMED"))
            .expect("armed row present");
        assert_eq!(armed_row.color, Color::Violet);
    }

    #[test]
    fn degraded_fixture_fires_campaign_stale_and_arming_key_armed_under_budget() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_degraded()).expect("valid");
        assert_eq!(frame.alarms.suppressed_count, 0);
        let ids: Vec<&str> = frame.alarms.shown.iter().map(|a| a.id.as_str()).collect();
        assert!(ids.contains(&"campaign_stale"));
        assert!(ids.contains(&"arming_key_armed"));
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
        assert_eq!(frame.alarms.shown[0].id, "campaign_orphaned");
        assert_eq!(frame.alarms.shown[0].priority, AlarmPriority::Critical);
        let suppressed_ids: Vec<&str> = frame.alarms.shown.iter().map(|a| a.id.as_str()).collect();
        assert!(!suppressed_ids.contains(&"arming_key_armed"), "journal is lowest priority, dropped first");
    }

    #[test]
    fn hopf_head_falls_back_to_none_when_absent() {
        let contract = contract().expect("valid");
        let mut state = fixture_healthy();
        state.hopf_head = None;
        let frame = render(&contract, &state).expect("valid");
        assert_eq!(frame.headline, "HOPF none");
    }
}
