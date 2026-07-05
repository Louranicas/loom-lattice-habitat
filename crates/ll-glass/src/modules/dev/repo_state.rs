//! Dev Glass — `repo_state` (Bays 3-4): repo, branch, worktree dirty count,
//! and ahead/behind both remotes, per `specs/TAB_TOPOLOGY_AND_GLASS.md` §5.
//! Topic `lattice://dev/repo_state`, cadence 5s (`DESIGN_P1.md` §1).

use crate::contract::{ContractError, ModuleContract};
use crate::modules::support::{
    build_frame, resolve_headline_color, suppress_alarms_when_stale, ModuleFrame,
};
use crate::renderkit::{ActiveAlarm, Color, RenderError, Staleness};

/// A remote being behind by more than this many commits is a diverged
/// remote.
pub const DIVERGED_BEHIND_THRESHOLD: u32 = 5;
/// A remote being ahead by more than this many commits needs a push.
pub const AHEAD_FAR_THRESHOLD: u32 = 20;

/// The pure state `repo_state` renders from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoState {
    /// The repo's short name/slug.
    pub repo: String,
    /// The current branch name.
    pub branch: String,
    /// Count of dirty (uncommitted-change) files in the worktree.
    pub dirty_count: u32,
    /// Commits ahead of the `origin` remote.
    pub ahead_origin: u32,
    /// Commits behind the `origin` remote.
    pub behind_origin: u32,
    /// Commits ahead of the `gitlab` remote.
    pub ahead_gitlab: u32,
    /// Commits behind the `gitlab` remote.
    pub behind_gitlab: u32,
    /// `true` if `HEAD` is currently detached.
    pub detached_head: bool,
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
        "../../../modules-fixtures/dev/repo_state/module.toml"
    ))
}

/// Renders `state` against `contract` into a [`ModuleFrame`].
///
/// # Errors
///
/// See [`build_frame`].
pub fn render(contract: &ModuleContract, state: &RepoState) -> Result<ModuleFrame, RenderError> {
    let diverged = state.behind_origin > DIVERGED_BEHIND_THRESHOLD || state.behind_gitlab > DIVERGED_BEHIND_THRESHOLD;
    let ahead_far = state.ahead_origin > AHEAD_FAR_THRESHOLD || state.ahead_gitlab > AHEAD_FAR_THRESHOLD;
    let dirty = state.dirty_count > 0;

    let mut alarms = Vec::new();
    if state.detached_head {
        alarms.push(ActiveAlarm::new("detached_head", ""));
    }
    if diverged {
        alarms.push(ActiveAlarm::new("remote_diverged", ""));
    }
    if dirty {
        alarms.push(ActiveAlarm::new("worktree_dirty", format!("{} file(s)", state.dirty_count)));
    }
    if ahead_far {
        alarms.push(ActiveAlarm::new("remote_ahead_far", ""));
    }

    let headline = format!(
        "{}\u{b7}{}\u{b7}dirty={}\u{b7}origin +{}/-{}\u{b7}gitlab +{}/-{}",
        state.repo,
        state.branch,
        state.dirty_count,
        state.ahead_origin,
        state.behind_origin,
        state.ahead_gitlab,
        state.behind_gitlab
    );
    let computed_color = if state.detached_head || diverged {
        Color::Red
    } else if dirty {
        Color::Amber
    } else if ahead_far {
        Color::Cyan
    } else {
        Color::DimWhite
    };
    let headline_color = resolve_headline_color(computed_color, state.staleness);

    let alarms = suppress_alarms_when_stale(alarms, state.staleness);
    build_frame(contract, headline, headline_color, &[], &alarms)
}

/// The healthy fixture: clean worktree, in sync with both remotes.
#[must_use]
pub fn fixture_healthy() -> RepoState {
    RepoState {
        repo: "loom-lattice-habitat".to_string(),
        branch: "main".to_string(),
        dirty_count: 0,
        ahead_origin: 0,
        behind_origin: 0,
        ahead_gitlab: 0,
        behind_gitlab: 0,
        detached_head: false,
        staleness: Staleness::Fresh,
    }
}

/// The degraded fixture: a dirty worktree with a few files touched — under
/// the alarm budget.
#[must_use]
pub fn fixture_degraded() -> RepoState {
    let mut state = fixture_healthy();
    state.dirty_count = 3;
    state
}

/// The stale fixture: this module's own topic frame has aged past its
/// stale threshold.
#[must_use]
pub fn fixture_stale() -> RepoState {
    let mut state = fixture_healthy();
    state.staleness = Staleness::Stale;
    state
}

/// The flood fixture: all four registered alarms fire at once.
#[must_use]
pub fn fixture_flood() -> RepoState {
    RepoState {
        repo: "loom-lattice-habitat".to_string(),
        branch: "wip/detached".to_string(),
        dirty_count: 12,
        ahead_origin: 25,
        behind_origin: 8,
        ahead_gitlab: 0,
        behind_gitlab: 0,
        detached_head: true,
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
        assert_eq!(contract.topic(), "lattice://dev/repo_state");
    }

    #[test]
    fn healthy_fixture_renders_quiet_dark() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_healthy()).expect("valid");
        assert!(frame.is_quiet());
        assert!(frame.headline.contains("loom-lattice-habitat"));
        assert!(frame.headline.contains("main"));
    }

    #[test]
    fn degraded_fixture_fires_worktree_dirty_under_budget() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_degraded()).expect("valid");
        assert_eq!(frame.alarms.suppressed_count, 0);
        assert_eq!(frame.alarms.shown.len(), 1);
        assert_eq!(frame.alarms.shown[0].id, "worktree_dirty");
        assert_eq!(frame.headline_color, Color::Amber);
    }

    #[test]
    fn stale_fixture_forces_grey_never_green_and_drops_alarms() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_stale()).expect("valid");
        assert_eq!(frame.headline_color, Color::Grey);
        assert!(frame.alarms.shown.is_empty());
    }

    #[test]
    fn flood_fixture_collapses_to_top_three_with_one_suppressed() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_flood()).expect("valid");
        assert_eq!(frame.alarms.shown.len(), 3);
        assert_eq!(frame.alarms.suppressed_count, 1);
        assert_eq!(frame.alarms.shown[0].id, "detached_head");
        assert_eq!(frame.alarms.shown[0].priority, AlarmPriority::Critical);
    }

    #[test]
    fn headline_reports_both_remotes_ahead_behind_counts() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_flood()).expect("valid");
        assert!(frame.headline.contains("+25/-8"));
        assert!(frame.headline.contains("+0/-0"));
    }
}
